export function fromBase64(b64: string): Uint8Array {
	b64 = b64.replace(/-/g, '+').replace(/_/g, '/')
	b64 = b64.replace(/[^A-Za-z0-9+/]/g, '')
	while (b64.length % 4) b64 += '='
	return Uint8Array.from(atob(b64), c => c.charCodeAt(0))
}

export function toHex(buf: Uint8Array): string {
	return Array.from(buf).map(b => b.toString(16).padStart(2, '0')).join('')
}

export function toUtf8(buf: Uint8Array): string | null {
	try { return new TextDecoder().decode(buf) } catch { return null }
}

export function readInt(buf: Uint8Array): number {
	let result = 0
	for (const byte of buf) result = result * 256 + byte
	return result
}

export function bufEquals(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false
	for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
	return true
}

export function parseOid(buf: Uint8Array): string {
	let result = ''
	let first = true
	let i = 0
	while (i < buf.length) {
		let value = 0
		let b: number
		do { b = buf[i++]; value = value * 128 + (b & 0x7f) } while (b & 0x80)
		if (first) {
			result += Math.floor(value / 40) + '.' + (value % 40)
			first = false
		} else {
			result += '.' + value
		}
	}
	return result
}
