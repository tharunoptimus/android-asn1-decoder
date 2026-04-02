import type {
	DerNode,
	AttestationData,
	AuthorizationList,
	RootOfTrust,
	AttestationApplicationId
} from '@/types/attestation'
import { parseDer } from './der'
import { toHex, toUtf8, readInt, bufEquals } from './bytes'
import { ATTESTATION_OID_BYTES, SecurityLevel, KeyPurpose, Algorithm, Digest, Origin } from './constants'

function nodes(node: DerNode): DerNode[] {
	return node.value as DerNode[]
}

function bytes(node: DerNode): Uint8Array {
	return node.value as Uint8Array
}

export function extractExtensionValue(certDer: Uint8Array): Uint8Array | null {
	const cert = parseDer(certDer)
	const tbs = nodes(nodes(cert[0])[0])

	for (const field of tbs) {
		if (field.tagClass === 2 && field.type === 3 && field.constructed) {
			const extensions = nodes(nodes(field)[0])
			for (const ext of extensions) {
				const children = nodes(ext)
				if (bufEquals(bytes(children[0]), ATTESTATION_OID_BYTES)) {
					return bytes(children[children.length - 1])
				}
			}
		}
	}

	return null
}

function parseRootOfTrust(asn1: DerNode): RootOfTrust | null {
	const children = asn1.value as DerNode[]
	if (!children?.length) return null
	return {
		verifiedBootKey: children[0] ? toHex(bytes(children[0])) : null,
		deviceLocked: children[1] ? bytes(children[1])[0] !== 0 : null,
		verifiedBootState: children[2] ? readInt(bytes(children[2])) : null,
		verifiedBootHash: children[3] ? toHex(bytes(children[3])) : null
	}
}

function parseAttestationApplicationId(asn1: DerNode): AttestationApplicationId | null {
	try {
		const inner = parseDer(bytes(asn1))[0]
		const seq = nodes(inner)
		const packageInfos = seq[0]
			? nodes(seq[0]).map(pkg => {
				const children = nodes(pkg)
				return {
					packageName: toUtf8(bytes(children[0])),
					version: readInt(bytes(children[1]))
				}
			})
			: []
		const signatureDigests = seq[1] ? nodes(seq[1]).map(sig => toHex(bytes(sig))) : []
		return { packageInfos, signatureDigests }
	} catch {
		return null
	}
}

function parseAuthorizationList(asn1: DerNode | undefined): AuthorizationList {
	const children = asn1?.value as DerNode[] | undefined
	if (!children?.length) return {}

	const authList: AuthorizationList = {}

	for (const item of children) {
		try {
			const inner = nodes(item)[0]
			switch (item.type) {
				case 1:   authList.purpose = nodes(inner).map(v => KeyPurpose[readInt(bytes(v))] ?? String(readInt(bytes(v)))); break
				case 2:   authList.algorithm = Algorithm[readInt(bytes(inner))] ?? String(readInt(bytes(inner))); break
				case 3:   authList.keySize = readInt(bytes(inner)); break
				case 5:   authList.digest = nodes(inner).map(v => Digest[readInt(bytes(v))] ?? String(readInt(bytes(v)))); break
				case 6:   authList.padding = nodes(inner).map(v => readInt(bytes(v))); break
				case 10:  authList.ecCurve = readInt(bytes(inner)); break
				case 200: authList.rsaPublicExponent = readInt(bytes(inner)); break
				case 303: authList.rollbackResistance = true; break
				case 400: authList.activeDateTime = new Date(readInt(bytes(inner))).toISOString(); break
				case 401: authList.originationExpireDateTime = new Date(readInt(bytes(inner))).toISOString(); break
				case 402: authList.usageExpireDateTime = new Date(readInt(bytes(inner))).toISOString(); break
				case 503: authList.noAuthRequired = true; break
				case 504: authList.userAuthType = readInt(bytes(inner)); break
				case 505: authList.authTimeout = readInt(bytes(inner)); break
				case 506: authList.allowWhileOnBody = true; break
				case 507: authList.trustedUserPresenceRequired = true; break
				case 508: authList.trustedConfirmationRequired = true; break
				case 509: authList.unlockedDeviceRequired = true; break
				case 600: authList.allApplications = true; break
				case 601: authList.applicationId = toHex(bytes(inner)); break
				case 701: authList.creationDateTime = new Date(readInt(bytes(inner))).toISOString(); break
				case 702: authList.origin = Origin[readInt(bytes(inner))] ?? String(readInt(bytes(inner))); break
				case 704: authList.rootOfTrust = parseRootOfTrust(inner); break
				case 705: authList.osVersion = readInt(bytes(inner)); break
				case 706: authList.osPatchLevel = readInt(bytes(inner)); break
				case 709: authList.attestationApplicationId = parseAttestationApplicationId(inner); break
				case 710: authList.attestationIdBrand = toUtf8(bytes(inner)); break
				case 711: authList.attestationIdDevice = toUtf8(bytes(inner)); break
				case 712: authList.attestationIdProduct = toUtf8(bytes(inner)); break
				case 713: authList.attestationIdSerial = toUtf8(bytes(inner)); break
				case 714: authList.attestationIdImei = toUtf8(bytes(inner)); break
				case 715: authList.attestationIdMeid = toUtf8(bytes(inner)); break
				case 716: authList.attestationIdManufacturer = toUtf8(bytes(inner)); break
				case 717: authList.attestationIdModel = toUtf8(bytes(inner)); break
				case 718: authList.vendorPatchLevel = readInt(bytes(inner)); break
				case 719: authList.bootPatchLevel = readInt(bytes(inner)); break
			}
		} catch { /* skip malformed fields */ }
	}

	return authList
}

export function parseAttestationExtension(asn1: DerNode): AttestationData {
	const seq = nodes(asn1)
	return {
		attestationVersion:       readInt(bytes(seq[0])),
		attestationSecurityLevel: SecurityLevel[readInt(bytes(seq[1]))] ?? readInt(bytes(seq[1])),
		keymasterVersion:         readInt(bytes(seq[2])),
		keymasterSecurityLevel:   SecurityLevel[readInt(bytes(seq[3]))] ?? readInt(bytes(seq[3])),
		attestationChallenge:     toHex(bytes(seq[4])),
		attestationChallengeUtf8: toUtf8(bytes(seq[4])),
		uniqueId:                 bytes(seq[5]).length ? toHex(bytes(seq[5])) : null,
		softwareEnforced:         parseAuthorizationList(seq[6]),
		teeEnforced:              parseAuthorizationList(seq[7])
	}
}
