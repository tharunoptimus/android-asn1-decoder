import { ShieldCheck } from 'lucide-react'
import styles from './Header.module.css'

export default function Header() {
	return (
		<header className={styles.header}>
			<div className={styles.logo}>
				<ShieldCheck size={16} color="white" strokeWidth={2.5} />
			</div>
			<h1 className={styles.title}>Attestation Decoder</h1>
			<span className={styles.subtitle}>Android Key Attestation</span>
		</header>
	)
}
