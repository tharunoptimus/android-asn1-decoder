import type { DerNode } from '@/types/attestation'

export function parseDer(buf: Uint8Array): DerNode[] {
	const items: DerNode[] = []
	let offset = 0

	while (offset < buf.length) {
		const firstByte = buf[offset++]
		const tagClass = (firstByte >> 6) & 0x03
		const constructed = (firstByte & 0x20) !== 0
		let type = firstByte & 0x1f

		if (type === 0x1f) {
			type = 0
			let b: number
			do { b = buf[offset++]; type = type * 128 + (b & 0x7f) } while (b & 0x80)
		}

		const lenByte = buf[offset++]
		let length: number

		if (lenByte & 0x80) {
			const lenBytes = lenByte & 0x7f
			length = 0
			for (let i = 0; i < lenBytes; i++) length = length * 256 + buf[offset++]
		} else {
			length = lenByte
		}

		const valueBytes = buf.subarray(offset, offset + length)
		offset += length

		items.push({
			tagClass,
			constructed,
			type,
			value: constructed ? parseDer(valueBytes) : valueBytes
		})
	}

	return items
}
