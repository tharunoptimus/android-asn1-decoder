import { useState } from 'react'
import Collapse from '@mui/material/Collapse'
import { ChevronDown } from 'lucide-react'
import Badge from './Badge'
import FieldRow from './FieldRow'
import styles from './AttestationCard.module.css'

interface AttestationCardProps {
	title: string
	badge?: string
	badgeVariant?: 'blue' | 'green' | 'gray'
	fields: Record<string, unknown>
	defaultCollapsed?: boolean
}

export default function AttestationCard({
	title,
	badge,
	badgeVariant = 'blue',
	fields,
	defaultCollapsed = false
}: AttestationCardProps) {
	const [collapsed, setCollapsed] = useState(defaultCollapsed)

	const entries = Object.entries(fields).filter(
		([, v]) => v !== null && v !== undefined && v !== ''
	)

	return (
		<div className={styles.card}>
			<button
				type="button"
				onClick={() => setCollapsed(prev => !prev)}
				className={styles.trigger}
			>
				<span className={styles.cardTitle}>{title}</span>
				{badge && <Badge variant={badgeVariant}>{badge}</Badge>}
				<ChevronDown
					size={16}
					className={`${styles.chevron} ${collapsed ? styles.chevronCollapsed : ''}`}
				/>
			</button>
			<Collapse in={!collapsed}>
				<div>
					{entries.map(([key, val]) => (
						<FieldRow key={key} label={key} value={val} />
					))}
				</div>
			</Collapse>
		</div>
	)
}
