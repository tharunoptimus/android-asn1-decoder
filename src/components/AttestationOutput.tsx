import { useState } from 'react'
import Button from '@mui/material/Button'
import { useAttestationStore } from '@/store/useAttestationStore'
import AttestationCard from './AttestationCard'
import styles from './AttestationOutput.module.css'

function SectionTitle({ children }: { children: React.ReactNode }) {
	return <p className={styles.sectionTitle}>{children}</p>
}

export default function AttestationOutput() {
	const result = useAttestationStore(s => s.result)
	const error = useAttestationStore(s => s.error)
	const [copied, setCopied] = useState(false)

	if (error) {
		return <div className={styles.error}>{error}</div>
	}

	if (!result) return null

	const { attestation, certificates } = result

	const metadataFields: Record<string, unknown> = {
		attestationVersion: attestation.attestationVersion,
		attestationSecurityLevel: attestation.attestationSecurityLevel,
		keymasterVersion: attestation.keymasterVersion,
		keymasterSecurityLevel: attestation.keymasterSecurityLevel,
		attestationChallenge: attestation.attestationChallenge,
		attestationChallengeUtf8: attestation.attestationChallengeUtf8,
		uniqueId: attestation.uniqueId
	}

	function copyJson() {
		navigator.clipboard.writeText(JSON.stringify(result, null, 2)).then(() => {
			setCopied(true)
			setTimeout(() => setCopied(false), 2000)
		})
	}

	return (
		<div>
			<div className={styles.toolbar}>
				<Button
					variant="outlined"
					size="small"
					onClick={copyJson}
					sx={{
						fontFamily: 'Inter, sans-serif',
						fontSize: '12px',
						fontWeight: 500,
						textTransform: 'none',
						color: copied ? '#16a34a' : '#64748b',
						borderColor: copied ? '#86efac' : '#e2e8f0',
						borderRadius: '6px',
						padding: '4px 12px',
						'&:hover': { backgroundColor: '#f8fafc', borderColor: '#e2e8f0' },
					}}
				>
					{copied ? 'Copied!' : 'Copy JSON'}
				</Button>
			</div>

			<SectionTitle>Attestation Metadata</SectionTitle>
			<AttestationCard
				title="Key Description"
				badge={String(attestation.attestationSecurityLevel)}
				badgeVariant="green"
				fields={metadataFields}
			/>

			<SectionTitle>TEE Enforced</SectionTitle>
			<AttestationCard
				title="TEE Enforced"
				badge="Hardware"
				badgeVariant="blue"
				fields={attestation.teeEnforced as Record<string, unknown>}
			/>

			<SectionTitle>Software Enforced</SectionTitle>
			<AttestationCard
				title="Software Enforced"
				badge="Software"
				badgeVariant="gray"
				fields={attestation.softwareEnforced as Record<string, unknown>}
			/>

			<SectionTitle>Certificate Chain</SectionTitle>
			{certificates.map(cert => {
				const label =
					cert.index === 0 ? 'Leaf'
					: cert.index === certificates.length - 1 ? 'Root'
					: 'Intermediate'

				return (
					<AttestationCard
						key={cert.index}
						title={`Certificate ${cert.index} - ${label}`}
						badge={cert.publicKeyAlgorithm}
						badgeVariant="gray"
						fields={{
							subject: cert.subject,
							issuer: cert.issuer,
							serialNumber: cert.serialNumber,
							notBefore: cert.notBefore,
							notAfter: cert.notAfter,
							publicKey: cert.publicKeyAlgorithm + (cert.keyDetails?.namedCurve ? ` (${cert.keyDetails.namedCurve})` : '')
						}}
						defaultCollapsed={cert.index > 0}
					/>
				)
			})}
		</div>
	)
}
