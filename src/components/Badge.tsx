import styles from './Badge.module.css'

interface BadgeProps {
	children: React.ReactNode
	variant?: 'blue' | 'green' | 'gray'
}

export default function Badge({ children, variant = 'blue' }: BadgeProps) {
	return (
		<span className={`${styles.badge} ${styles[variant]}`}>
			{children}
		</span>
	)
}
