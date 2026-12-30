/**
 * 会话复用以命中上游缓存。
 *
 * 之前每次请求都建新会话（conversation_id 为空、need_create_conversation 为 true），
 * 并把完整历史序列化成一条消息发过去。服务端两边都拿不到好处：
 *   - 每次都是新会话，上下文从零开始；
 *   - 历史每次都重发，缓存命中率永远是 0%。
 *
 * 实测网页版的做法（抓包 + 复现）：
 *   第一轮 need_create_conversation=true，拿到 conversation_id；
 *   第二轮传同一个 id、need_create_conversation=false、last_message_index 递增，
 *   只发新消息，历史由服务端保存。第二轮验证模型确实记得上一轮。
 *
 * 所以这里做的是：给「一段对话」算一个稳定的键，把 conversation_id 存下来复用。
 *
 * 键怎么算：用**除最后一条之外的全部消息**、模型/推理档位、system 指令、
 * 工具定义和输出格式一起做 sha256。
 *   - 同一段历史继续聊 → 前缀不变 → 命中同一个会话，上游只算新增部分
 *   - 历史、工具、system 指令、图片或档位被改 → 键变化 → 开新会话
 *   - 新对话 → 前缀为空 → 走首次创建
 *
 * 为什么不复用「临时会话」那套清理逻辑：临时会话（conversation_type=3）是用完即删的，
 * 删了就没有上下文可复用。这里是长期会话：请求成功后由 registry 保存 conversationId，
 * 过期或超出上限时再删对应会话。
 */
import { createHash, randomUUID } from 'node:crypto'
import { mkdir, readdir, readFile, rename, unlink, writeFile, stat } from 'node:fs/promises'
import { join } from 'node:path'
import { cacheRoot } from './paths.mjs'

/** 会话闲置超过这个时间就丢弃，避免无限堆积 */
const TTL_MS = 2 * 60 * 60_000
/** 每个账号最多保留多少条会话记录 */
const MAX_ENTRIES = 32


function digest(value) {
  if (value === undefined || value === null) return ''
  const text = typeof value === 'string' ? value : JSON.stringify(value)
  return createHash('sha256').update(text).digest('hex')
}

function imageDigests(images) {
  if (!Array.isArray(images) || !images.length) return []
  return images.map((image) => digest(String(image)))
}

function toolCallsShape(toolCalls) {
  if (!Array.isArray(toolCalls) || !toolCalls.length) return []
  return toolCalls.map((call) => [
    call?.id ?? '',
    call?.type ?? '',
    call?.function?.name ?? '',
    call?.function?.arguments ?? '',
  ])
}

/**
 * 算会话键。
 *
 * @param {Array} messages 归一化后的对话消息（不含 system / developer）
 * @param {object} selected 选中的模型
 * @param {object} context system 指令、工具定义、输出格式等会话级设定
 * @returns {string} 32 位十六进制键
 */
export function historyKey(messages, selected, context = {}) {
  if (!messages.length) return 'empty'
  const shape = {
    // 换模型或推理档位就得换会话：不同设定下的上下文不通用
    model: [
      selected.key,
      selected.modeId,
      selected.agentMode,
      selected.effort ?? '',
      selected.level ?? '',
    ].join('|'),
    context: {
      instructions: digest(context.instructions ?? null),
      tools: digest(context.tools ?? null),
      output: digest({
        structured: context.structured ?? false,
        schema: context.schema ?? null,
        jsonObject: context.jsonObject ?? false,
        toolChoice: context.toolChoice ?? null,
        parallel: context.parallel ?? null,
      }),
    },
    history: messages.map((m) => [
      m.role,
      m.content ?? '',
      toolCallsShape(m.tool_calls),
      m.tool_call_id ?? '',
      imageDigests(m.images),
    ]),
  }
  return createHash('sha256').update(JSON.stringify(shape)).digest('hex').slice(0, 32)
}

export function conversationKey(messages, selected, context = {}) {
  // 最后一条是这次要问的，不参与前缀——它变了不该导致换会话
  const prefix = messages.slice(0, -1)
  return {
    key: historyKey(prefix, selected, context),
    prefixCount: prefix.length,
  }
}

export class ConversationRegistry {
  constructor(session) {
    this.session = session
    this.dir = join(cacheRoot(), 'contexts', createHash('sha256').update(`${session.profile}:${session.uid}`).digest('hex'))
  }

  file(key) {
    return join(this.dir, `${key}.json`)
  }

  /** 读出这个键对应的会话记录，没有就返回 undefined */
  async get(key) {
    if (key === 'empty') return undefined
    try {
      const raw = await readFile(this.file(key), 'utf8')
      const record = JSON.parse(raw)
      if (!record?.conversationId) return undefined
      if (Date.now() - (record.updatedAt ?? 0) > TTL_MS) return undefined
      return record
    } catch (error) {
      // 文件不存在是正常的（第一次聊这个话题），静默返回。
      // 但**文件在、解析失败**说明缓存坏了——那种要清掉，
      // 否则每次请求都会读一个坏文件、每次都要失败一次。
      if (error?.code !== 'ENOENT') {
        await unlink(this.file(key)).catch(() => {})
        console.warn(`[doubao] 会话缓存损坏已丢弃（${key.slice(0, 8)}…）：${error.message}`)
      }
      return undefined
    }
  }

  /** 记下会话 id 与当前进度 */
  async put(key, record) {
    if (key === 'empty') return
    await mkdir(this.dir, { recursive: true, mode: 0o700 })
    const next = { ...record, updatedAt: Date.now() }
    const temp = `${this.file(key)}.${randomUUID()}.part`
    await writeFile(temp, JSON.stringify(next), { mode: 0o600 })
    await rename(temp, this.file(key))
  }

  /**
   * 清掉过期和超量的记录；被淘汰的会话交给 onEvict 在服务端删除。
   * 同一 conversationId 仍被其他存活键引用时不会删服务端会话。
   */
  async prune(onEvict) {
    let names
    try { names = await readdir(this.dir) }
    catch { return }
    const entries = []
    const now = Date.now()
    for (const name of names) {
      const path = join(this.dir, name)
      // 写一半被中断留下的 .part 文件：put() 里 writeFile 成功但 rename 失败时会有。
      // 它们永远不会被读到（get 只认 .json），但刚写入的可能正在等 rename，只清旧的。
      if (/\.part$/.test(name)) {
        try {
          const info = await stat(path)
          if (now - info.mtimeMs > 60_000) await unlink(path).catch(() => {})
        } catch { /* 已经没了 */ }
        continue
      }
      if (!/^[a-f0-9]{32}\.json$/.test(name)) continue
      try {
        const [info, raw] = await Promise.all([stat(path), readFile(path, 'utf8')])
        let record
        try { record = JSON.parse(raw) } catch { /* 坏文件直接删 */ }
        entries.push({ path, mtime: info.mtimeMs, record })
      } catch { /* 没了就算了 */ }
    }
    const alive = entries
      .filter((item) => now - item.mtime <= TTL_MS)
      .sort((a, b) => b.mtime - a.mtime)
    const keep = new Set(alive.slice(0, MAX_ENTRIES))
    const evicted = []
    for (const item of entries) {
      if (keep.has(item)) continue
      await unlink(item.path).catch(() => {})
      if (item.record?.conversationId) evicted.push(item.record)
    }
    if (!onEvict || !evicted.length) return
    const aliveIds = new Set(alive.slice(0, MAX_ENTRIES).map((item) => item.record?.conversationId).filter(Boolean))
    const handled = new Set()
    for (const record of evicted) {
      const id = String(record.conversationId)
      if (aliveIds.has(id) || handled.has(id)) continue
      handled.add(id)
      try { await onEvict(record) }
      catch (error) { console.warn(`[doubao] 过期会话清理失败（${id.slice(0, 6)}…）：${error.message}`) }
    }
  }
}
