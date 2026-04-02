import styles from './FieldValue.module.css'

function Tag({ children, dim = false }: { children: React.ReactNode; dim?: boolean }) {
	return (
		<span className={`${styles.tag} ${dim ? styles.tagDim : ''}`}>
			{children}
		</span>
	)
}

function formatHex(s: string): React.ReactNode {
	if (/^[0-9a-f]{128,}$/i.test(s)) {
		return <span title={s}>{s.slice(0, 32)}...</span>
	}
	return s
}

export default function FieldValue({ value }: { value: unknown }): React.ReactElement {
	if (value === null || value === undefined) {
		return <span className={styles.null}>null</span>
	}

	if (typeof value === 'boolean') {
		return <Tag dim={!value}>{String(value)}</Tag>
	}

	if (Array.isArray(value)) {
		if (value.length === 0) return <span className={styles.null}>empty</span>

		if (typeof value[0] === 'object' && value[0] !== null) {
			return (
				<div className={styles.nested}>
					{value.map((v, i) => (
						<div key={i}><FieldValue value={v} /></div>
					))}
				</div>
			)
		}

		return (
			<div className={styles.tags}>
				{(value as (string | number)[]).map((v, i) => (
					<Tag key={i}>{v}</Tag>
				))}
			</div>
		)
	}

	if (typeof value === 'object') {
		const entries = Object.entries(value as Record<string, unknown>).filter(
			([, v]) => v !== null && v !== undefined
		)
		return (
			<div className={styles.nested}>
				{entries.map(([k, v]) => (
					<div key={k} className={styles.nestedRow}>
						<span className={styles.nestedKey}>{k}:</span>
						<span className={styles.nestedVal}><FieldValue value={v} /></span>
					</div>
				))}
			</div>
		)
	}

	if (typeof value === 'number') return <span>{value}</span>

	return <span>{formatHex(String(value))}</span>
}
