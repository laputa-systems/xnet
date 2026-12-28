##! Bounded outbound byte queue used by the relay for backpressure.
##!
##! Data that cannot be written to a peer yet stays in an explicit queue with a
##! caller-supplied byte limit; pushing past the limit is refused so a slow
##! receiver cannot make the relay allocate without bound. The queue also
##! batches and trims its chunks so the server can drain several queued frames
##! in one write without copying the whole remaining queue on every frame.

use bytes
use contracts.error as xerr

## Default outbound queue limit per connection, in bytes. One MiB holds about
## 850 relay frames carrying a 1200-byte WireGuard payload, covering a burst
## while the server drains at its per-tick send budget. The server bounds the
## total by `max_connections * queue_limit_bytes`.
export const DEFAULT_LIMIT_BYTES = 1048576

## Pending outbound bytes as ordered chunks.
export type OutQueue = {chunks: List[Bytes], bytes: Int}

## The empty outbound queue.
export pure empty() -> OutQueue {
  OutQueue(chunks: [], bytes: 0)
}

## Whether `size` more bytes fit under `limit_bytes`.
export pure fits(queue: OutQueue, size: Int, limit_bytes: Int) -> Bool {
  limit_bytes >= 1 and size >= 0 and queue.bytes + size <= limit_bytes
}

## Appends one chunk if the queue stays within `limit_bytes`.
export pure push(queue: OutQueue, data: Bytes, limit_bytes: Int) -> Result[OutQueue, Error] {
  if limit_bytes < 1 { return Err(xerr.XnetError.Invalid("relay queue limit must be positive")) }
  if data.len() == 0 { return Ok(queue) }
  let total = queue.bytes + data.len()
  if total > limit_bytes { return Err(xerr.XnetError.Bounds(limit: limit_bytes, received: total)) }
  Ok(OutQueue(chunks: [@queue.chunks, data], bytes: total))
}

## Copies up to `max_bytes` from the front of the queue without consuming it,
## so a sender can coalesce several queued chunks into one write.
export pure peek(queue: OutQueue, max_bytes: Int) -> Bytes {
  if max_bytes <= 0 or queue.bytes == 0 { return bytes.concat([]) }
  var remaining = max_bytes
  var parts: List[Bytes] = []
  var index = 0
  while index < queue.chunks.len() and remaining > 0 {
    let chunk = queue.chunks[index]
    if chunk.len() <= remaining {
      parts += [chunk]
      remaining -= chunk.len()
    } else {
      parts += [chunk.slice(0, remaining)]
      remaining = 0
    }
    index += 1
  }
  bytes.concat(parts)
}

## Removes `sent` bytes from the front of the queue.
export pure consume(queue: OutQueue, sent: Int) -> Result[OutQueue, Error] {
  if sent < 0 or sent > queue.bytes { return Err(xerr.XnetError.Invalid("queue consume is out of range")) }
  if sent == 0 { return Ok(queue) }
  var remaining = sent
  var skip = 0
  while skip < queue.chunks.len() and remaining >= queue.chunks[skip].len() {
    remaining -= queue.chunks[skip].len()
    skip += 1
  }
  var chunks = queue.chunks[skip..]
  if remaining > 0 {
    if chunks.is_empty() { return Err(xerr.XnetError.Invalid("queue consume exceeds its chunks")) }
    let head = chunks[0]
    if remaining >= head.len() { return Err(xerr.XnetError.Invalid("queue consume exceeds its chunks")) }
    chunks[0] = head.slice(remaining, head.len() - remaining)
  }
  Ok(OutQueue(chunks:, bytes: queue.bytes - sent))
}
