export interface DerNode {
	tagClass: number
	constructed: boolean
	type: number
	value: DerNode[] | Uint8Array
}

export interface CertInfo {
	index: number
	serialNumber: string
	subject: string
	issuer: string
	notBefore: string
	notAfter: string
	publicKeyAlgorithm: string
	keyDetails: { namedCurve?: string }
}

export interface RootOfTrust {
	verifiedBootKey: string | null
	deviceLocked: boolean | null
	verifiedBootState: number | null
	verifiedBootHash: string | null
}

export interface PackageInfo {
	packageName: string | null
	version: number
}

export interface AttestationApplicationId {
	packageInfos: PackageInfo[]
	signatureDigests: string[]
}

export interface AuthorizationList {
	purpose?: string[]
	algorithm?: string
	keySize?: number
	digest?: string[]
	padding?: number[]
	ecCurve?: number
	rsaPublicExponent?: number
	rollbackResistance?: boolean
	activeDateTime?: string
	originationExpireDateTime?: string
	usageExpireDateTime?: string
	noAuthRequired?: boolean
	userAuthType?: number
	authTimeout?: number
	allowWhileOnBody?: boolean
	trustedUserPresenceRequired?: boolean
	trustedConfirmationRequired?: boolean
	unlockedDeviceRequired?: boolean
	allApplications?: boolean
	applicationId?: string
	creationDateTime?: string
	origin?: string
	rootOfTrust?: RootOfTrust | null
	osVersion?: number
	osPatchLevel?: number
	attestationApplicationId?: AttestationApplicationId | null
	attestationIdBrand?: string | null
	attestationIdDevice?: string | null
	attestationIdProduct?: string | null
	attestationIdSerial?: string | null
	attestationIdImei?: string | null
	attestationIdMeid?: string | null
	attestationIdManufacturer?: string | null
	attestationIdModel?: string | null
	vendorPatchLevel?: number
	bootPatchLevel?: number
}

export interface AttestationData {
	attestationVersion: number
	attestationSecurityLevel: string | number
	keymasterVersion: number
	keymasterSecurityLevel: string | number
	attestationChallenge: string
	attestationChallengeUtf8: string | null
	uniqueId: string | null
	softwareEnforced: AuthorizationList
	teeEnforced: AuthorizationList
}

export interface DecodedAttestation {
	certificates: CertInfo[]
	attestation: AttestationData
}
