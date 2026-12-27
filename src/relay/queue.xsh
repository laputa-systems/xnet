##! Bounded outbound byte queue used by the relay for backpressure.
##!
##! Data that cannot be written to a peer yet stays in an explicit queue with a
##! caller-supplied byte limit; pushing past the limit is refused so a slow
##! receiver cannot make the relay allocate without bound.

use contracts.error as xerr

## Default outbound queue limit per connection, in bytes.
export const DEFAULT_LIMIT_BYTES = 262144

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

## Removes `sent` bytes from the front of the queue.
export pure consume(queue: OutQueue, sent: Int) -> Result[OutQueue, Error] {
  if sent < 0 or sent > queue.bytes { return Err(xerr.XnetError.Invalid("queue consume is out of range")) }
  if sent == 0 { return Ok(queue) }
  var remaining = sent
  var chunks: List[Bytes] = []
  for chunk in queue.chunks {
    if remaining == 0 {
      chunks += [chunk]
    } else if remaining >= chunk.len() {
      remaining -= chunk.len()
    } else {
      chunks += [chunk.slice(remaining, chunk.len() - remaining)]
      remaining = 0
    }
  }
  if remaining != 0 { return Err(xerr.XnetError.Invalid("queue consume exceeds its chunks")) }
  Ok(OutQueue(chunks:, bytes: queue.bytes - sent))
}
