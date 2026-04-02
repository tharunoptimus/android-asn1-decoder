export const ATTESTATION_OID_BYTES = new Uint8Array([
	0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11
])

export const SecurityLevel: Record<number, string> = {
	0: 'Software',
	1: 'TrustedEnvironment',
	2: 'StrongBox'
}

export const KeyPurpose: Record<number, string> = {
	0: 'Encrypt',
	1: 'Decrypt',
	2: 'Sign',
	3: 'Verify',
	4: 'DeriveKey',
	5: 'WrapKey',
	6: 'AgreeKey'
}

export const Algorithm: Record<number, string> = {
	1: 'RSA',
	3: 'EC',
	32: 'AES',
	33: 'HMAC'
}

export const Digest: Record<number, string> = {
	0: 'NONE',
	1: 'MD5',
	2: 'SHA1',
	3: 'SHA224',
	4: 'SHA256',
	5: 'SHA384',
	6: 'SHA512'
}

export const Origin: Record<number, string> = {
	0: 'Generated',
	1: 'Derived',
	2: 'Imported',
	3: 'Unknown'
}

export const OID_NAMES: Record<string, string> = {
	'2.5.4.3': 'CN',
	'2.5.4.6': 'C',
	'2.5.4.7': 'L',
	'2.5.4.8': 'ST',
	'2.5.4.10': 'O',
	'2.5.4.11': 'OU'
}

export const OID_ALGO: Record<string, string> = {
	'1.2.840.113549.1.1.1': 'RSA',
	'1.2.840.10045.2.1': 'EC'
}

export const OID_CURVE: Record<string, string> = {
	'1.2.840.10045.3.1.7': 'P-256',
	'1.3.132.0.34': 'P-384',
	'1.3.132.0.35': 'P-521'
}
