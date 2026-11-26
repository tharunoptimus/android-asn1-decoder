const AttDecoder = (() => {
	const OIDS = { '2.5.4.3': 'CN', '2.5.4.5': 'serialNumber', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.12': 'title' }
	const PROVISIONING_INFO_OID = '1.3.6.1.4.1.11129.2.1.30'
	const KEY_DESCRIPTION_OID = '1.3.6.1.4.1.11129.2.1.17'
	const OLD_HARDWARE_ROOT_SERIAL = 'f92009e853b6b045'
	const LEVELS = { 0: 'Software', 1: 'TrustedEnvironment', 2: 'StrongBox' }

	const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')

	const readTlv = (buf, pos) => {
		const tag = buf[pos]
		let len = buf[pos + 1]
		let hdr = 2
		if (len & 0x80) {
			const n = len & 0x7f
			len = 0
			for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i]
			hdr = 2 + n
		}
		return { tag, pos, start: pos + hdr, end: pos + hdr + len }
	}

	const children = (buf, tlv) => {
		const out = []
		let p = tlv.start
		while (p < tlv.end) {
			const c = readTlv(buf, p)
			out.push(c)
			p = c.end
		}
		return out
	}

	const decodeOid = (buf, tlv) => {
		const bytes = buf.slice(tlv.start, tlv.end)
		const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40]
		let value = 0
		for (let i = 1; i < bytes.length; i++) {
			value = value * 128 + (bytes[i] & 0x7f)
			if (!(bytes[i] & 0x80)) {
				parts.push(value)
				value = 0
			}
		}
		return parts.join('.')
	}

	const decodeString = (buf, tlv) => {
		const bytes = buf.slice(tlv.start, tlv.end)
		if (tlv.tag === 0x1e) return new TextDecoder('utf-16be').decode(bytes)
		if ([0x0c, 0x13, 0x16, 0x14, 0x0d].includes(tlv.tag)) return new TextDecoder('utf-8').decode(bytes)
		return hex(bytes)
	}

	const decodeName = (buf, nameTlv) =>
		children(buf, nameTlv).flatMap((rdn) =>
			children(buf, rdn).map((pair) => {
				const [oidTlv, valueTlv] = children(buf, pair)
				const oid = decodeOid(buf, oidTlv)
				return { oid, name: OIDS[oid] ?? oid, value: decodeString(buf, valueTlv) }
			})
		)

	const decodeTime = (buf, tlv) => {
		const text = new TextDecoder().decode(buf.slice(tlv.start, tlv.end))
		const long = tlv.tag === 0x18
		const year = long ? Number(text.slice(0, 4)) : (Number(text.slice(0, 2)) >= 50 ? 1900 : 2000) + Number(text.slice(0, 2))
		const rest = text.slice(long ? 4 : 2)
		return Date.UTC(year, Number(rest.slice(0, 2)) - 1, Number(rest.slice(2, 4)), Number(rest.slice(4, 6)), Number(rest.slice(6, 8)), Number(rest.slice(8, 10)))
	}

	const nameText = (attrs) => attrs.map((a) => `${a.name}=${a.value}`).join(', ')

	const decodeCbor = (bytes) => {
		let p = 0
		const uint = (info) => {
			if (info < 24) return info
			const size = { 24: 1, 25: 2, 26: 4, 27: 8 }[info]
			let value = 0
			for (let i = 0; i < size; i++) value = value * 256 + bytes[p++]
			return value
		}
		const read = () => {
			const first = bytes[p++]
			const major = first >> 5
			const info = first & 31
			const n = major === 7 ? info : uint(info)
			if (major === 0) return n
			if (major === 1) return -1 - n
			if (major === 2) {
				const out = hex(bytes.slice(p, p + n))
				p += n
				return out
			}
			if (major === 3) {
				const out = new TextDecoder().decode(bytes.slice(p, p + n))
				p += n
				return out
			}
			if (major === 4) return Array.from({ length: n }, read)
			if (major === 5) {
				const out = {}
				for (let i = 0; i < n; i++) {
					const key = read()
					out[key] = read()
				}
				return out
			}
			if (major === 6) return read()
			return info === 20 ? false : info === 21 ? true : null
		}
		return read()
	}

	const parseExtensions = (buf, fields) => {
		const holder = fields.find((f) => f.tag === 0xa3)
		if (!holder) return []
		const [list] = children(buf, holder)
		return children(buf, list).map((ext) => {
			const parts = children(buf, ext)
			const value = parts[parts.length - 1]
			return { oid: decodeOid(buf, parts[0]), critical: parts.length === 3 && buf[parts[1].start] !== 0, bytes: buf.slice(value.start, value.end) }
		})
	}

	const parseCert = (buf) => {
		const cert = readTlv(buf, 0)
		const [tbs] = children(buf, cert)
		const fields = children(buf, tbs)
		const shift = fields[0].tag === 0xa0 ? 1 : 0
		const serialTlv = fields[shift]
		const [notBeforeTlv, notAfterTlv] = children(buf, fields[shift + 3])
		const subject = decodeName(buf, fields[shift + 4])
		const issuer = decodeName(buf, fields[shift + 2])
		return {
			serial: hex(buf.slice(serialTlv.start, serialTlv.end)).replace(/^0+/, ''),
			subject,
			issuer,
			subjectText: nameText(subject),
			issuerText: nameText(issuer),
			notBefore: decodeTime(buf, notBeforeTlv),
			notAfter: decodeTime(buf, notAfterTlv),
			extensions: parseExtensions(buf, fields)
		}
	}

	const parseKeyDescription = (bytes) => {
		const [version, attLevel, kmVersion, kmLevel] = children(bytes, readTlv(bytes, 0))
		const num = (t) => bytes.slice(t.start, t.end).reduce((n, b) => n * 256 + b, 0)
		return {
			attestationVersion: num(version),
			attestationSecurityLevel: LEVELS[num(attLevel)] ?? `unknown(${num(attLevel)})`,
			keymasterVersion: num(kmVersion),
			keymasterSecurityLevel: LEVELS[num(kmLevel)] ?? `unknown(${num(kmLevel)})`
		}
	}

	const base64ToBytes = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))

	const roleOf = (i, n) => (i === n - 1 ? 'root' : i === n - 2 ? 'under root' : i === 0 ? 'leaf' : i === 1 ? 'attestation' : 'intermediate')

	const attr = (cert, oid) => cert.subject.find((a) => a.oid === oid)?.value

	const signerOf = (root) => {
		const cn = attr(root, '2.5.4.3') ?? ''
		if (/software attestation root/i.test(cn) || /software attestation root/i.test(root.subjectText)) return 'Software attestation root'
		if (attr(root, '2.5.4.5')?.toLowerCase() === OLD_HARDWARE_ROOT_SERIAL || cn === 'Key Attestation CA1') return 'Google hardware root'
		return 'Other root'
	}

	const decodeObject = (objectText, refTs) => {
		try {
			const parts = objectText.split('.').filter(Boolean)
			if (parts.length < 2) return { ok: false, error: 'fewer than 2 certificates' }
			const certs = parts.map((p) => parseCert(base64ToBytes(p)))
			const n = certs.length
			const keyExt = certs[0].extensions.find((e) => e.oid === KEY_DESCRIPTION_OID)
			if (!keyExt) return { ok: false, error: 'no key description extension on the first certificate', certs }
			const key = parseKeyDescription(keyExt.bytes)
			const provIndex = certs.findIndex((c) => c.extensions.some((e) => e.oid === PROVISIONING_INFO_OID))
			let provInfo = null
			if (provIndex >= 0) {
				try {
					provInfo = decodeCbor(certs[provIndex].extensions.find((e) => e.oid === PROVISIONING_INFO_OID).bytes)
				} catch {
					provInfo = null
				}
			}
			const view = certs.map((c, i) => ({
				role: roleOf(i, n),
				serial: c.serial,
				subjectText: c.subjectText,
				issuerText: c.issuerText,
				notBefore: c.notBefore,
				notAfter: c.notAfter,
				extensions: c.extensions.map((e) => ({ oid: e.oid, critical: e.critical, bytesHex: e.oid === PROVISIONING_INFO_OID ? hex(e.bytes) : '' }))
			}))
			return {
				ok: true,
				count: n,
				certs: view,
				hasOid: provIndex >= 0,
				oidRole: provIndex >= 0 ? roleOf(provIndex, n) : null,
				provInfo,
				attLevel: key.attestationSecurityLevel,
				kmLevel: key.keymasterSecurityLevel,
				attVersion: key.attestationVersion,
				signer: signerOf(certs[n - 1]),
				rootSerial: certs[n - 1].serial,
				rootText: certs[n - 1].subjectText,
				expiredAt: (ts) => view.filter((c) => c.notAfter < ts).map((c) => c.role)
			}
		} catch (err) {
			return { ok: false, error: err.message }
		}
	}

	const SIG_ALGS = {
		'1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
		'1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
		'1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
		'1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
		'1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
		'1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
		'1.2.840.113549.1.1.13': 'sha512WithRSAEncryption'
	}
	const CURVES = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521' }
	const EXT_NAMES = {
		'2.5.29.14': 'subjectKeyIdentifier',
		'2.5.29.15': 'keyUsage',
		'2.5.29.19': 'basicConstraints',
		'2.5.29.31': 'cRLDistributionPoints',
		'2.5.29.32': 'certificatePolicies',
		'2.5.29.35': 'authorityKeyIdentifier',
		'2.5.29.37': 'extendedKeyUsage',
		'1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
		'1.3.6.1.4.1.11129.2.1.17': 'Android key attestation (KeyDescription)',
		'1.3.6.1.4.1.11129.2.1.30': 'ProvisioningInfo (remotely provisioned)'
	}
	const KEY_USAGE_BITS = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly']

	const decodeKeyUsage = (bytes) => {
		const bits = []
		const data = bytes.slice(4)
		KEY_USAGE_BITS.forEach((name, i) => {
			if (data[Math.floor(i / 8)] !== undefined && (data[Math.floor(i / 8)] & (0x80 >> (i % 8)))) bits.push(name)
		})
		return bits.join(', ') || 'none'
	}

	const decodeBasicConstraints = (bytes) => {
		const seq = readTlv(bytes, 0)
		const parts = children(bytes, seq)
		const isCa = parts.some((p) => p.tag === 0x01 && bytes[p.start] !== 0)
		const pathLen = parts.find((p) => p.tag === 0x02)
		return `CA ${isCa ? 'true' : 'false'}${pathLen ? `, pathLen ${bytes.slice(pathLen.start, pathLen.end).reduce((n, b) => n * 256 + b, 0)}` : ''}`
	}

	const rsaBits = (bytes) => {
		const seq = readTlv(bytes, 1)
		const [modulus] = children(bytes, seq)
		const mod = bytes.slice(modulus.start, modulus.end)
		const lead = mod[0] === 0 ? 1 : 0
		const top = mod[lead] ?? 0
		return (mod.length - lead) * 8 - (8 - (top ? 32 - Math.clz32(top) : 0))
	}

	const certDetails = (buf) => {
		const base = parseCert(buf)
		const cert = readTlv(buf, 0)
		const [tbs] = children(buf, cert)
		const fields = children(buf, tbs)
		const shift = fields[0].tag === 0xa0 ? 1 : 0
		const sigOid = decodeOid(buf, children(buf, fields[shift + 1])[0])
		const [algId, keyBits] = children(buf, fields[shift + 5])
		const algParts = children(buf, algId)
		const algOid = decodeOid(buf, algParts[0])
		let publicKey = algOid
		if (algOid === '1.2.840.10045.2.1') {
			const curveOid = algParts[1] ? decodeOid(buf, algParts[1]) : ''
			publicKey = `EC ${CURVES[curveOid] ?? curveOid}`
		} else if (algOid === '1.2.840.113549.1.1.1') {
			publicKey = `RSA ${rsaBits(buf.slice(keyBits.start, keyBits.end))} bits`
		}
		return {
			...base,
			version: shift ? buf[children(buf, fields[0])[0].start] + 1 : 1,
			signatureAlgorithm: SIG_ALGS[sigOid] ?? sigOid,
			publicKey,
			selfIssued: base.subjectText === base.issuerText,
			extensionList: base.extensions.map((e) => ({
				oid: e.oid,
				name: EXT_NAMES[e.oid] ?? '',
				critical: e.critical,
				summary: e.oid === '2.5.29.15' ? decodeKeyUsage(e.bytes) : e.oid === '2.5.29.19' ? decodeBasicConstraints(e.bytes) : e.oid === '1.3.6.1.4.1.11129.2.1.30' ? JSON.stringify(decodeCborSafe(e.bytes)) : `${e.bytes.length} bytes`
			}))
		}
	}

	const decodeCborSafe = (bytes) => {
		try {
			return decodeCbor(bytes)
		} catch {
			return hex(bytes)
		}
	}

	const readTlvG = (buf, pos) => {
		const first = buf[pos]
		let tag = first & 0x1f
		let p = pos + 1
		if (tag === 0x1f) {
			tag = 0
			let b
			do {
				b = buf[p++]
				tag = tag * 128 + (b & 0x7f)
			} while (b & 0x80)
		}
		let len = buf[p++]
		if (len & 0x80) {
			const n = len & 0x7f
			len = 0
			for (let i = 0; i < n; i++) len = len * 256 + buf[p++]
		}
		return { cls: first >> 6, constructed: (first & 0x20) !== 0, tag, universal: first & 0x1f, start: p, end: p + len }
	}

	const childrenG = (buf, tlv) => {
		const out = []
		let p = tlv.start
		while (p < tlv.end) {
			const c = readTlvG(buf, p)
			out.push(c)
			p = c.end
		}
		return out
	}

	const intOf = (buf, tlv) => {
		const bytes = buf.slice(tlv.start, tlv.end)
		let n = 0
		for (const b of bytes) n = n * 256 + b
		return n
	}

	const ENUMS = {
		purpose: { 0: 'ENCRYPT', 1: 'DECRYPT', 2: 'SIGN', 3: 'VERIFY', 4: 'DERIVE_KEY', 5: 'WRAP_KEY', 6: 'AGREE_KEY', 7: 'ATTEST_KEY' },
		algorithm: { 1: 'RSA', 3: 'EC', 32: 'AES', 33: '3DES', 128: 'HMAC' },
		digest: { 0: 'NONE', 1: 'MD5', 2: 'SHA1', 3: 'SHA-224', 4: 'SHA-256', 5: 'SHA-384', 6: 'SHA-512' },
		padding: { 1: 'NONE', 2: 'RSA_OAEP', 3: 'RSA_PSS', 4: 'RSA_PKCS1_1_5_ENCRYPT', 5: 'RSA_PKCS1_1_5_SIGN', 64: 'PKCS7' },
		blockMode: { 1: 'ECB', 2: 'CBC', 3: 'CTR', 32: 'GCM' },
		ecCurve: { 0: 'P-224', 1: 'P-256', 2: 'P-384', 3: 'P-521', 4: 'CURVE_25519' },
		origin: { 0: 'GENERATED', 1: 'DERIVED', 2: 'IMPORTED', 3: 'UNKNOWN', 4: 'SECURELY_IMPORTED' },
		userAuthType: { 0: 'NONE', 1: 'PASSWORD', 2: 'FINGERPRINT', 4: 'FACE?', 0xffffffff: 'ANY' }
	}

	const AUTH_TAGS = {
		1: ['purpose', 'set', 'purpose'],
		2: ['algorithm', 'int', 'algorithm'],
		3: ['keySize', 'int'],
		4: ['blockMode', 'set', 'blockMode'],
		5: ['digest', 'set', 'digest'],
		6: ['padding', 'set', 'padding'],
		7: ['callerNonce', 'null'],
		8: ['minMacLength', 'int'],
		10: ['ecCurve', 'int', 'ecCurve'],
		200: ['rsaPublicExponent', 'int'],
		203: ['mgfDigest', 'set', 'digest'],
		303: ['rollbackResistance', 'null'],
		305: ['earlyBootOnly', 'null'],
		400: ['activeDateTime', 'time'],
		401: ['originationExpireDateTime', 'time'],
		402: ['usageExpireDateTime', 'time'],
		405: ['usageCountLimit', 'int'],
		503: ['noAuthRequired', 'null'],
		504: ['userAuthType', 'int', 'userAuthType'],
		505: ['authTimeout', 'int'],
		506: ['allowWhileOnBody', 'null'],
		507: ['trustedUserPresenceRequired', 'null'],
		508: ['trustedConfirmationRequired', 'null'],
		509: ['unlockedDeviceRequired', 'null'],
		701: ['creationDateTime', 'time'],
		702: ['origin', 'int', 'origin'],
		704: ['rootOfTrust', 'rootOfTrust'],
		705: ['osVersion', 'osVersion'],
		706: ['osPatchLevel', 'patch'],
		709: ['attestationApplicationId', 'appId'],
		710: ['attestationIdBrand', 'string'],
		711: ['attestationIdDevice', 'string'],
		712: ['attestationIdProduct', 'string'],
		713: ['attestationIdSerial', 'string'],
		714: ['attestationIdImei', 'string'],
		715: ['attestationIdMeid', 'string'],
		716: ['attestationIdManufacturer', 'string'],
		717: ['attestationIdModel', 'string'],
		718: ['vendorPatchLevel', 'patch'],
		719: ['bootPatchLevel', 'patch'],
		720: ['deviceUniqueAttestation', 'null'],
		723: ['attestationIdSecondImei', 'string'],
		724: ['moduleHash', 'hex']
	}

	const BOOT_STATES = { 0: 'Verified', 1: 'SelfSigned', 2: 'Unverified', 3: 'Failed' }

	const osVersionText = (n) => `${Math.floor(n / 10000)}.${Math.floor((n % 10000) / 100)}.${n % 100} (${n})`
	const patchText = (n) => {
		const t = String(n)
		return t.length === 6 ? `${t.slice(0, 4)}-${t.slice(4)} (${n})` : t.length === 8 ? `${t.slice(0, 4)}-${t.slice(4, 6)}-${t.slice(6)} (${n})` : String(n)
	}

	const decodeAppId = (buf, octet) => {
		const inner = buf.slice(octet.start, octet.end)
		try {
			const [packages, digests] = childrenG(inner, readTlvG(inner, 0))
			return {
				packages: childrenG(inner, packages).map((p) => {
					const [name, version] = childrenG(inner, p)
					return { name: new TextDecoder().decode(inner.slice(name.start, name.end)), version: intOf(inner, version) }
				}),
				signatureDigests: childrenG(inner, digests).map((d) => hex(inner.slice(d.start, d.end)))
			}
		} catch {
			return { raw: hex(inner) }
		}
	}

	const decodeRootOfTrust = (buf, seq) => {
		const parts = childrenG(buf, seq)
		const out = {}
		for (const part of parts) {
			if (part.universal === 4 && out.verifiedBootKey === undefined) out.verifiedBootKey = hex(buf.slice(part.start, part.end))
			else if (part.universal === 4) out.verifiedBootHash = hex(buf.slice(part.start, part.end))
			else if (part.universal === 1) out.deviceLocked = buf[part.start] !== 0
			else if (part.universal === 10) out.verifiedBootState = BOOT_STATES[intOf(buf, part)] ?? intOf(buf, part)
		}
		return out
	}

	const decodeAuthList = (buf, listTlv) => {
		const out = []
		for (const el of childrenG(buf, listTlv)) {
			if (el.cls !== 2) continue
			const def = AUTH_TAGS[el.tag]
			const inner = childrenG(buf, el)[0]
			const name = def ? def[0] : `tag ${el.tag}`
			const kind = def ? def[1] : 'unknown'
			const enumMap = def ? ENUMS[def[2]] : undefined
			const named = (n) => (enumMap?.[n] ? `${enumMap[n]} (${n})` : String(n))
			let value
			if (!inner) value = 'present'
			else if (kind === 'null') value = 'true'
			else if (kind === 'int') value = named(intOf(buf, inner))
			else if (kind === 'set') value = childrenG(buf, inner).map((x) => named(intOf(buf, x))).join(', ')
			else if (kind === 'time') value = `${new Date(intOf(buf, inner)).toISOString()} (${intOf(buf, inner)} ms)`
			else if (kind === 'osVersion') value = osVersionText(intOf(buf, inner))
			else if (kind === 'patch') value = patchText(intOf(buf, inner))
			else if (kind === 'string') value = new TextDecoder().decode(buf.slice(inner.start, inner.end))
			else if (kind === 'hex') value = hex(buf.slice(inner.start, inner.end))
			else if (kind === 'rootOfTrust') value = decodeRootOfTrust(buf, inner)
			else if (kind === 'appId') value = decodeAppId(buf, inner)
			else value = inner.universal === 2 ? String(intOf(buf, inner)) : hex(buf.slice(inner.start, inner.end))
			out.push({ tag: el.tag, name, value })
		}
		return out
	}

	const printable = (bytes) => bytes.length > 0 && bytes.every((b) => b >= 32 && b < 127)

	const decodeKeyDescription = (buf) => {
		const seq = readTlvG(buf, 0)
		const parts = childrenG(buf, seq)
		const [version, attLevel, kmVersion, kmLevel, challenge, uniqueId, software, hardware] = parts
		const challengeBytes = buf.slice(challenge.start, challenge.end)
		return {
			attestationVersion: intOf(buf, version),
			attestationSecurityLevel: LEVELS[intOf(buf, attLevel)] ?? intOf(buf, attLevel),
			keymasterVersion: intOf(buf, kmVersion),
			keymasterSecurityLevel: LEVELS[intOf(buf, kmLevel)] ?? intOf(buf, kmLevel),
			challengeHex: hex(challengeBytes),
			challengeText: printable(challengeBytes) ? new TextDecoder().decode(challengeBytes) : '',
			uniqueIdHex: hex(buf.slice(uniqueId.start, uniqueId.end)),
			softwareEnforced: software ? decodeAuthList(buf, software) : [],
			hardwareEnforced: hardware ? decodeAuthList(buf, hardware) : []
		}
	}

	const extractObjectText = (input) => {
		const text = String(input ?? '').trim()
		if (!text) return ''
		if (/BEGIN CERTIFICATE/.test(text)) {
			return [...text.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)].map((m) => m[1].replace(/\s+/g, '')).join('.')
		}
		const marker = text.indexOf('attestationObject=')
		if (marker >= 0) return (text.slice(marker + 'attestationObject='.length).match(/^[A-Za-z0-9+/=_.\s-]+/)?.[0] ?? '').replace(/\s+/g, '')
		if (text.startsWith('{') || text.startsWith('[')) {
			try {
				let found = ''
				const walk = (v, depth) => {
					if (found || depth > 8 || v == null) return
					if (typeof v === 'string') {
						if (/^AttestationDto\[/.test(v)) found = extractObjectText(v)
						return
					}
					if (typeof v === 'object') {
						if (typeof v.attestationObject === 'string') found = v.attestationObject
						else for (const child of Object.values(v)) walk(child, depth + 1)
					}
				}
				const parsed = JSON.parse(text)
				if (typeof parsed?.result?._raw === 'string') walk(JSON.parse(parsed.result._raw), 0)
				if (!found) walk(parsed, 0)
				if (found) return found.replace(/\s+/g, '')
			} catch {
				// fall through to plain handling
			}
		}
		return text.split(/[\s.]+/).filter(Boolean).join('.')
	}

	const inspectObject = (input, refTs) => {
		const objectText = extractObjectText(input)
		if (!objectText) throw new Error('nothing to decode')
		const parts = objectText.split('.').filter(Boolean)
		const bufs = parts.map((p) => base64ToBytes(p))
		const certs = bufs.map(certDetails)
		const n = certs.length
		const keyExt = certs[0].extensions.find((e) => e.oid === KEY_DESCRIPTION_OID)
		const key = keyExt ? decodeKeyDescription(keyExt.bytes) : null
		const provIndex = certs.findIndex((c) => c.extensions.some((e) => e.oid === PROVISIONING_INFO_OID))
		const root = certs[n - 1]
		return {
			objectText,
			count: n,
			key,
			hasOid: provIndex >= 0,
			oidRole: provIndex >= 0 ? roleOf(provIndex, n) : null,
			signer: signerOf(root),
			certs: certs.map((c, i) => ({
				role: roleOf(i, n),
				...c,
				expired: c.notAfter < refTs,
				notYetValid: c.notBefore > refTs,
				extensions: undefined,
				bytes: bufs[i].length
			}))
		}
	}

	return { decodeObject, inspectObject, extractObjectText, PROVISIONING_INFO_OID, KEY_DESCRIPTION_OID }
})()
