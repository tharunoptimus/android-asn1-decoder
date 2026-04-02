import type { DecodedAttestation } from '@/types/attestation'
import { fromBase64 } from './bytes'
import { parseDer } from './der'
import { parseCertInfo } from './certificate'
import { extractExtensionValue, parseAttestationExtension } from './attestation'

export function decodeAttestationObject(input: string): DecodedAttestation {
	const certStrings = input.trim().split('.').filter(s => s.length > 0)
	const certDers = certStrings.map(b64 => fromBase64(b64))

	const extValueBuf = extractExtensionValue(certDers[0])
	if (!extValueBuf) throw new Error('No attestation extension found - not a valid attestation cert')

	const attestation = parseAttestationExtension(parseDer(extValueBuf)[0])
	const certificates = certDers.map((der, idx) => parseCertInfo(der, idx))

	return { certificates, attestation }
}
