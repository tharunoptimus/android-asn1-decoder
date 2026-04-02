import type { DerNode, CertInfo } from '@/types/attestation'
import { parseDer } from './der'
import { parseOid, toHex, toUtf8 } from './bytes'
import { OID_NAMES, OID_ALGO, OID_CURVE } from './constants'

function nodes(node: DerNode): DerNode[] {
	return node.value as DerNode[]
}

function bytes(node: DerNode): Uint8Array {
	return node.value as Uint8Array
}

export function parseTime(node: DerNode): string {
	const str = toUtf8(bytes(node))!
	if (node.type === 23) {
		const y = parseInt(str.slice(0, 2))
		const year = y >= 50 ? 1900 + y : 2000 + y
		return new Date(
			`${year}-${str.slice(2, 4)}-${str.slice(4, 6)}T${str.slice(6, 8)}:${str.slice(8, 10)}:${str.slice(10, 12)}Z`
		).toISOString()
	}
	return new Date(
		`${str.slice(0, 4)}-${str.slice(4, 6)}-${str.slice(6, 8)}T${str.slice(8, 10)}:${str.slice(10, 12)}:${str.slice(12, 14)}Z`
	).toISOString()
}

export function parseName(asn1: DerNode): string {
	const parts: string[] = []
	for (const rdn of nodes(asn1)) {
		for (const atv of nodes(rdn)) {
			const children = nodes(atv)
			const oid = parseOid(bytes(children[0]))
			const val = toUtf8(bytes(children[1])) ?? toHex(bytes(children[1]))
			parts.push(`${OID_NAMES[oid] ?? oid}=${val}`)
		}
	}
	return parts.join(', ')
}

export function parseCertInfo(derBuf: Uint8Array, index: number): CertInfo {
	const cert = parseDer(derBuf)
	const tbs = nodes(nodes(cert[0])[0])
	let idx = 0

	if (tbs[idx].tagClass === 2 && tbs[idx].type === 0) idx++

	const serialNumber = toHex(bytes(tbs[idx++]))
	idx++ // signature AlgorithmIdentifier
	const issuer = parseName(tbs[idx++])
	const validity = tbs[idx++]
	const notBefore = parseTime(nodes(validity)[0])
	const notAfter = parseTime(nodes(validity)[1])
	const subject = parseName(tbs[idx++])
	const spki = tbs[idx]

	const algoId = nodes(spki)[0]
	const algoOid = parseOid(bytes(nodes(algoId)[0]))
	const algo = OID_ALGO[algoOid] ?? algoOid
	const keyDetails: { namedCurve?: string } = {}

	if (algo === 'EC' && nodes(algoId)[1]) {
		const curveOid = parseOid(bytes(nodes(algoId)[1]))
		keyDetails.namedCurve = OID_CURVE[curveOid] ?? curveOid
	}

	return { index, serialNumber, subject, issuer, notBefore, notAfter, publicKeyAlgorithm: algo, keyDetails }
}
