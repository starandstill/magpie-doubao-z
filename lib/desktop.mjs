/**
 * 从豆包桌面客户端（Doubao.exe）的 Chromium 配置里读出登录 Cookie。
 *
 * Windows 上 Chromium 用两层：`Local State` 的 os_crypt.encrypted_key 由
 * DPAPI 保护，解出 32 字节 AES-256-GCM 主密钥；每条 Cookie 的
 * encrypted_value 是 `v10`/`v11` + 12 字节 nonce + 密文 + 16 字节 tag，
 * 明文前面还有一段 32 字节的 SHA-256(host) 前缀，得切掉。
 *
 * 新版 Chromium 改用 app-bound（`v20`）加密，密钥由系统服务按可执行文件
 * 绑定，普通进程解不开。遇到这种情况直接报清楚，不要去猜。
 */
import { createCipheriv, createDecipheriv, createHash, randomUUID } from 'node:crypto'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { copyFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unprotect } from './dpapi.mjs'
import { readCookies } from './sqlite.mjs'

const DPAPI_PREFIX = Buffer.from('DPAPI', 'ascii')
const execFileAsync = promisify(execFile)

/** Local State 里的主密钥 */
async function masterKey(userDataDir) {
  let state
  try {
    state = JSON.parse(await readFile(join(userDataDir, 'Local State'), 'utf8'))
  } catch (cause) {
    if (cause.code === 'ENOENT') {
      throw new Error(
        `在 ${userDataDir} 找不到豆包客户端的配置文件。` +
        '请确认已经安装并登录豆包客户端；如果装在别的位置，登录时把数据目录填成它自己的 User Data 路径。',
      )
    }
    throw new Error(`读取 ${join(userDataDir, 'Local State')} 失败：${cause.message}`)
  }
  const encoded = state?.os_crypt?.encrypted_key
  if (!encoded) throw new Error('Local State 里没有 os_crypt.encrypted_key。')
  const raw = Buffer.from(encoded, 'base64')
  if (!raw.subarray(0, 5).equals(DPAPI_PREFIX)) throw new Error('encrypted_key 不是 DPAPI 格式。')
  const key = await unprotect(raw.subarray(5))
  if (key.length !== 32) throw new Error(`主密钥长度异常：${key.length} 字节。`)
  return { key, state }
}

function decryptValue(key, encrypted, host) {
  if (!encrypted?.length) return ''
  const prefix = encrypted.subarray(0, 3).toString('ascii')
  if (prefix === 'v20') {
    throw new Error(
      '该配置的 Cookie 使用 app-bound 加密（v20），插件进程解不开。' +
      '请在豆包客户端里退出登录再重新登录（会换回 v10），或改用粘贴 Cookie。',
    )
  }
  if (prefix !== 'v10' && prefix !== 'v11') {
    // 没有前缀说明是明文（老版本或 Linux 布局）
    return encrypted.toString('utf8')
  }
  const nonce = encrypted.subarray(3, 15)
  const payload = encrypted.subarray(15)
  if (payload.length < 17) return ''
  const tag = payload.subarray(payload.length - 16)
  const body = payload.subarray(0, payload.length - 16)
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAuthTag(tag)
  let plain = Buffer.concat([decipher.update(body), decipher.final()])
  // v10 的密文前面会带 32 字节 host 摘要。Chromium 用的是**数据库里原样的
  // host_key**（`.doubao.com` 带点），不是去掉点的那个。
  // 之前只试一种，摘要对不上时静默保留前缀，值就成了「32 字节二进制 + 明文」，
  // 表面上没报错，后面才表现为 Cookie 头非法，极难排查。这里两种都试。
  if (plain.length > 32) {
    const candidates = [host, host.replace(/^\./, ''), `.${host.replace(/^\./, '')}`]
    for (const candidate of candidates) {
      const digest = createHash('sha256').update(candidate).digest()
      if (plain.subarray(0, 32).equals(digest)) {
        plain = plain.subarray(32)
        break
      }
    }
  }
  return plain.toString('utf8')
}

/**
 * 找出该读哪个 profile 目录。
 *
 * 豆包客户端用的是标准 Chromium 多 profile 布局：登录态在
 * `User Data\Default` 或 `User Data\Profile N` 下面，具体是哪个由
 * `Local State` 的 `profile.last_used` 决定。用户在客户端里切过账号，
 * 就会多出一个 `Profile 2` 之类的目录。
 *
 * 注意 `User Data\aha\users\<hash>\` 那套目录**不是** Chromium profile，
 * 里面只有 cache 和客户端自己的数据，没有 Cookies 文件。早期版本按那个
 * 路径去找，必然落空。
 *
 * 所以：
 *  - 用户手填的 profile 名一律接受
 *  - auto 时以 `last_used` 为准（客户端自己记的当前账号），最后回落 Default
 */
function resolveProfile(state, wanted) {
  if (wanted && wanted !== 'auto') return wanted
  const last = state?.profile?.last_used
  if (typeof last === 'string' && last) return last
  return 'Default'
}

/**
 * 客户端运行时 Cookies 会被独占锁住，copyFile/readFile 都会 EBUSY。
 * 管理员权限下用 VSS 卷影副本拿一份一致性快照（连同 -wal / -shm）。
 * 非管理员会失败，此时调用方给出可照做的提示。
 */
async function copyCookiesViaVss(source, snapshot) {
  const script = join(tmpdir(), `doubao-vss-${randomUUID()}.ps1`)
  const sourcePath = source
  const destPath = snapshot
  const ps = String.raw`$ErrorActionPreference = 'Stop'
$src = $env:DOUBAO_VSS_SRC
$dst = $env:DOUBAO_VSS_DST
$vol = [System.IO.Path]::GetPathRoot($src)
$rel = $src.Substring($vol.Length)
$cls = [wmiclass]'Win32_ShadowCopy'
$r = $cls.Create($vol, 'ClientAccessible')
if ($r.ReturnValue -ne 0) { throw "Win32_ShadowCopy.Create returned $($r.ReturnValue) (administrator required)" }
$id = $r.ShadowID
$s = $null
try {
  $s = Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $id } | Select-Object -First 1
  if (-not $s) { throw 'VSS shadow not found' }
  $base = $s.DeviceObject + '\' + $rel
  [System.IO.File]::Copy($base, $dst, $true)
  foreach ($suffix in @('-wal', '-shm')) {
    try {
      $from = $base + $suffix
      if (Test-Path -LiteralPath $from) { [System.IO.File]::Copy($from, $dst + $suffix, $true) }
    } catch { }
  }
} finally {
  if ($s) { $s.Delete() | Out-Null }
}
`
  await writeFile(script, ps, 'utf8')
  try {
    await execFileAsync('powershell.exe', [
      '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script,
    ], {
      windowsHide: true,
      timeout: 60_000,
      env: { ...process.env, DOUBAO_VSS_SRC: sourcePath, DOUBAO_VSS_DST: destPath },
    })
  } catch (error) {
    const detail = String(error.stderr || error.message || error).trim().slice(0, 300)
    throw new Error(`VSS 快照读取 Cookies 失败：${detail}`)
  } finally {
    await rm(script, { force: true })
  }
}

/**
 * 读一个配置的登录态。
 * @returns {{profile: string, cookies: Array, clientInfo: object, clientVersion: string}}
 */
export async function importDesktop(userDataDir, wantedProfile = 'auto') {
  const { key, state } = await masterKey(userDataDir)
  const profile = resolveProfile(state, wantedProfile)
  const profileDir = join(userDataDir, profile)

  // 客户端运行时锁着 Cookies，先复制一份再读。
  // Chromium 新版把 Cookies 放在 Network/ 子目录，老布局在 profile 根下，两处都试。
  const temp = await mkdtemp(join(tmpdir(), 'doubao-cookies-'))
  let rows
  try {
    const snapshot = join(temp, 'Cookies')
    let source
    let viaVss = false
    const lockedCodes = new Set(['EBUSY', 'EPERM', 'EACCES'])
    for (const candidate of [join(profileDir, 'Network', 'Cookies'), join(profileDir, 'Cookies')]) {
      try {
        await copyFile(candidate, snapshot)
        source = candidate
        break
      } catch (error) {
        if (error.code === 'ENOENT') continue
        if (!lockedCodes.has(error.code)) throw error
        // 客户端正在运行，Cookies 被独占锁住。先退一步尝试直接读，
        // 仍不行就（Windows 管理员下）用 VSS 卷影副本复制一份快照。
        try {
          const raw = await readFile(candidate)
          await writeFile(snapshot, raw)
          source = candidate
          break
        } catch (readError) {
          if (process.platform === 'win32') {
            try {
              await copyCookiesViaVss(candidate, snapshot)
              source = candidate
              viaVss = true
              break
            } catch (vssError) {
              throw new Error(
                `读不到当前登录的账号：豆包客户端正开着，把 Cookies 文件锁住了，VSS 快照也失败（${vssError.message}）。\n\n` +
                `可以这样做：\n` +
                `  1. 以管理员身份运行 magpie（VSS 需要管理员权限），再试一次；或\n` +
                `  2. 把豆包客户端完全退出（任务栏右键 → 退出，或任务管理器结束进程），再试一次；或\n` +
                `  3. 改用「粘贴豆包 Cookie」：在客户端/浏览器登录 doubao.com 后，从开发者工具或抓包复制完整 Cookie。`,
              )
            }
          }
          throw new Error(
            `读不到当前登录的账号：豆包客户端正开着，把 Cookies 文件锁住了。\n\n` +
            `两个办法：\n` +
            `  1. 把豆包客户端完全退出（任务栏右键 → 退出，或任务管理器结束进程），再试一次；\n` +
            `  2. 或者改用「粘贴豆包 Cookie」：浏览器里登录 doubao.com，从开发者工具复制 Cookie。`,
          )
        }
      }
    }
    if (!source) throw new Error(`配置 ${profile} 里没有 Cookies 文件，请确认豆包客户端已登录。`)
    // -wal / -shm 必须一起复制：客户端开着的时候，最近的写入（比如刚登录的账号）
    // 往往还在 WAL 里，没 checkpoint 到主库。只复制主库会读到旧数据。
    // readCookies 会自动合并同目录下的 -wal。
    let walCopied = viaVss
    if (!viaVss) {
      for (const suffix of ['-wal', '-shm']) {
        try {
          await copyFile(`${source}${suffix}`, `${snapshot}${suffix}`)
          if (suffix === '-wal') walCopied = true
        } catch { /* 没有这个文件是正常的（已 checkpoint 过） */ }
      }
    }
    rows = (await readCookies(snapshot)).rows
    if (walCopied && process.env.DOUBAO_DEBUG) {
      console.log(`[doubao] 已合并 WAL（${profile}${viaVss ? '，VSS 快照' : ''}）`)
    }
  } finally {
    await rm(temp, { recursive: true, force: true })
  }

  const cookies = []
  for (const row of rows) {
    const domain = String(row.host || '')
    if (domain !== 'doubao.com' && !domain.endsWith('.doubao.com') && !domain.endsWith('bytedance.com')) continue
    let value = row.value || ''
    if (!value && row.encrypted?.length) {
      // Chromium 的 v10 前缀摘要用的是**数据库里原样的 host_key**（`.doubao.com` 带点）。
      // 之前这里去掉前导点再算，摘要对不上，前缀剥不掉，值会变成
      // 「32 字节二进制 + 明文」的垃圾串——而且**不报错**，后面才表现为
      // Cookie 头非法 / 校验失败，很难查。所以先按原样算，失败再试去点的。
      try {
        value = decryptValue(key, Buffer.from(row.encrypted), domain)
      } catch { /* 下面再试另一种 */ }
      if (!value) {
        try { value = decryptValue(key, Buffer.from(row.encrypted), domain.replace(/^\./, '')) }
        catch { /* 两种都不行就跳过这条 */ }
      }
    }
    if (!value) continue
    cookies.push({
      name: row.name,
      value,
      domain: domain.replace(/^\./, ''),
      path: row.path || '/',
      expires: row.expires || 0,
      secure: Boolean(row.secure),
      httpOnly: Boolean(row.httpOnly),
    })
  }
  if (!cookies.some((cookie) => (cookie.name === 'sessionid' || cookie.name === 'sessionid_ss') && cookie.value)) {
    throw new Error('该配置没有豆包登录会话，请先在豆包客户端登录。')
  }

  const clientInfo = await readClientIdentity(profileDir, state)
  return { profile, cookies, clientInfo, clientVersion: String(state?.doubao_version || state?.app_version || '') }
}

/**
 * 设备标识。
 *
 * 豆包要求三个数字 id 与客户端一致：device_id 在 Local State 的 aha.device，
 * web_id / user_unique_id 在对话页的 localStorage 的 tea cache 里。
 * 这里直接扫 leveldb 目录里的 .log/.ldb 找那段 JSON，不引第三方解析库。
 */
async function readClientIdentity(profileDir, state) {
  const deviceId = String(state?.aha?.device?.device_id ?? '')
  const tokens = await findTeaCache(join(profileDir, 'Local Storage', 'leveldb'))
  const clientInfo = {
    deviceId,
    webId: tokens?.web_id != null ? String(tokens.web_id) : '',
    teaUuid: tokens?.user_unique_id != null ? String(tokens.user_unique_id) : '',
  }

  // tea cache 是**按 profile** 存的，只有开过对话页的那个 profile 里才有。
  // 而设备标识是设备级的——两个 profile 的 aha.device.device_id 是同一个值。
  //
  // 所以当前 profile 没有时，去别的 profile 找一遍。真实场景：客户端默认
  // 用 Profile 2（last_used），但对话页是在 Default 里开的，只认当前 profile
  // 就永远拿不到 webId。
  if (!clientInfo.webId || !clientInfo.teaUuid) {
    const fallback = await findTeaCacheInSiblingProfiles(profileDir)
    if (fallback) {
      if (!clientInfo.webId && fallback.web_id != null) clientInfo.webId = String(fallback.web_id)
      if (!clientInfo.teaUuid && fallback.user_unique_id != null) clientInfo.teaUuid = String(fallback.user_unique_id)
    }
  }

  // webId / teaUuid 只作为「本机记录的值」优先使用；读不到时留空，
  // initialize() 会用 /alice/user/launch 下发的 config.web_id 补齐。
  // 早期版本在这里硬抛错，导致没打开过对话页的新装客户端完全无法导入。
  for (const name of Object.keys(clientInfo)) {
    if (!/^[1-9]\d*$/.test(clientInfo[name])) clientInfo[name] = ''
  }
  return clientInfo
}

/**
 * 在其他 profile 里找 tea cache。
 *
 * userDataDir 是 profileDir 的上一级。按目录名排序逐个试，命中就返回。
 */
async function findTeaCacheInSiblingProfiles(profileDir) {
  const { readdir, stat } = await import('node:fs/promises')
  const { dirname, basename } = await import('node:path')
  const base = dirname(profileDir)
  const current = basename(profileDir)

  let names
  try { names = await readdir(base) }
  catch { return undefined }

  const profiles = []
  for (const name of names) {
    if (name === current) continue
    if (!/^(Default|Profile \d+)$/i.test(name)) continue
    const dir = join(base, name)
    try {
      const info = await stat(join(dir, 'Local Storage', 'leveldb'))
      if (info.isDirectory()) profiles.push(name)
    } catch { /* 这个 profile 没有 leveldb */ }
  }
  // Default 优先：最早的那个 profile 最可能有对话记录
  profiles.sort((a, b) => (a === 'Default' ? -1 : b === 'Default' ? 1 : a.localeCompare(b)))

  for (const name of profiles) {
    const tokens = await findTeaCache(join(base, name, 'Local Storage', 'leveldb'))
    if (tokens?.web_id != null || tokens?.user_unique_id != null) return tokens
  }
  return undefined
}

/**
 * 挑出对话应用那条 tea cache。
 *
 * 同一台机器的 localStorage 里会有好几条 `__tea_cache_tokens_<aid>`：
 *
 *   aid=582478   来源 chrome://doubao-b...（客户端自身）
 *   aid=582478   来源 https://www.doubao.com/（对话页，要的是这个）
 *   aid=2562     来源 chrome://doubao-cha...
 *
 * **按来源域名判断，不按 aid。** aid 是产品线的编号，豆包改版就可能变；
 * 而每条记录紧跟着的 URL 前缀直接说明了它是哪个页面写的，这个语义不会变。
 *
 * aid 随产品线变化，不把产品编号当锚点，改为按来源 URL 判断。
 */
function pickConversationTokens(candidates) {
  if (!candidates.length) return undefined

  // 优先 www.doubao.com 的
  const onSite = candidates.filter((c) => /https?:\/\/www\.doubao\.com/i.test(c.source))
  if (onSite.length) {
    // 同域名下取时间戳最新的
    return onSite.sort((a, b) => (Number(b.tokens.timestamp) || 0) - (Number(a.tokens.timestamp) || 0))[0].tokens
  }
  // 没有对话页记录时，退而求其次：排除 chrome:// 这类扩展/内置页
  const notInternal = candidates.filter((c) => !/^chrome(-extension)?:\/\//i.test(c.source))
  if (notInternal.length) return notInternal[0].tokens

  // 全都不像对话页，只能给第一条，总比没有好
  return candidates[0].tokens
}

async function findTeaCache(dir) {
  const { readdir } = await import('node:fs/promises')
  let names
  try { names = await readdir(dir) }
  catch { return undefined }

  const candidates = []
  for (const name of names) {
    if (!/\.(log|ldb)$/.test(name)) continue
    let raw
    try { raw = await readFile(join(dir, name)) }
    catch { continue }
    // leveldb 记录里 key/value 都带前缀，直接按 JSON 特征抓匹配。
    //
    // 注意键名后面紧跟的是别的字节（本机实测是 `u` / `r`），
    // 所以数字后面**不能加 `\b`**——`8` 和 `u` 都是单词字符，`\b` 不成立，
    // 整个正则就永远匹配不上。
    //
    // 每条记录后面还跟着它写入时的来源 URL（`\x01K_https://...` 那种），
    // 一并抓出来用于判断这条是不是对话页写的。
    //
    // 注意这里不能用 `[\s\S]{0,80}` 去捞后续 80 字节——那样会把下一条记录的
    // 开头也吃进来，lastIndex 越过下一条导致漏匹配。只匹配紧跟着的 URL 本身。
    const text = raw.toString('latin1')
    const pattern = /__tea_cache_tokens_(\d+)[\s\S]{0,80}?(\{"[^]*?\})(?=[^\x20-\x7e]|$)[^\x20-\x7eA-Za-z]*(?:[A-Za-z]_)?((?:https?|chrome(?:-extension)?):\/\/[^\x00-\x20"']*)?/g
    let match
    while ((match = pattern.exec(text))) {
      try {
        const parsed = JSON.parse(match[2])
        if (!parsed || (parsed.web_id == null && parsed.user_unique_id == null)) continue
        candidates.push({ aid: match[1], tokens: parsed, source: match[3] || '' })
      } catch { /* 落半截的记录跳过 */ }
    }
  }

  return pickConversationTokens(candidates)
}

/** 供测试：用给定密钥解一条 Cookie */
export const _internal = { decryptValue, resolveProfile, findTeaCache, findTeaCacheInSiblingProfiles }
