import { useState } from 'react'
import { Copy, Check } from 'lucide-react'
import FieldValue from './FieldValue'
import styles from './FieldRow.module.css'

interface FieldRowProps {
	label: string
	value: unknown
}

function isCopyable(value: unknown): value is string | number {
	return typeof value === 'string' || typeof value === 'number'
}

export default function FieldRow({ label, value }: FieldRowProps) {
	const [copied, setCopied] = useState(false)

	function copy() {
		navigator.clipboard.writeText(String(value)).then(() => {
			setCopied(true)
			setTimeout(() => setCopied(false), 1500)
		})
	}

	return (
		<div className={styles.row}>
			<div className={styles.key}>{label}</div>
			<div className={styles.val}>
				<FieldValue value={value} />
				{isCopyable(value) && (
					<button
						type="button"
						onClick={copy}
						className={`${styles.copyBtn} ${copied ? styles.copyBtnSuccess : ''}`}
						title="Copy value"
					>
						{copied
							? <Check size={12} strokeWidth={2.5} />
							: <Copy size={12} strokeWidth={2} />
						}
					</button>
				)}
			</div>
		</div>
	)
}