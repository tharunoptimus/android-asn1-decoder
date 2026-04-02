import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import { useAttestationStore } from '@/store/useAttestationStore'
import styles from './AttestationInput.module.css'

export default function AttestationInput() {
	const input = useAttestationStore(s => s.input)
	const setInput = useAttestationStore(s => s.setInput)
	const decode = useAttestationStore(s => s.decode)
	const clear = useAttestationStore(s => s.clear)

	return (
		<div className={styles.section}>
			<label className={styles.label}>Attestation Object</label>
			<TextField
				multiline
				minRows={4}
				maxRows={4}
				fullWidth
				placeholder="Paste your dot-separated base64 attestation object here..."
				value={input}
				onChange={e => setInput(e.target.value)}
				onKeyDown={e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) decode() }}
				sx={{
					'& .MuiInputBase-root': {
						fontFamily: 'Consolas, ui-monospace, monospace',
						fontSize: '12px',
						lineHeight: 1.6,
						backgroundColor: '#f8fafc',
						borderRadius: '8px',
						alignItems: 'flex-start',
					},
					'& .MuiInputBase-inputMultiline': {
						overflowY: 'auto !important',
						resize: 'none',
					},
					'& .MuiOutlinedInput-notchedOutline': {
						borderColor: '#e2e8f0',
					},
					'& .MuiInputBase-root:hover .MuiOutlinedInput-notchedOutline': {
						borderColor: '#e2e8f0',
					},
					'& .MuiInputBase-root.Mui-focused .MuiOutlinedInput-notchedOutline': {
						borderColor: '#0070f3',
						borderWidth: '1px',
					},
					'& .MuiInputBase-input::placeholder': {
						color: '#94a3b8',
						opacity: 1,
					},
				}}
			/>
			<div className={styles.actions}>
				<Button
					variant="contained"
					onClick={decode}
					sx={{
						fontFamily: 'Inter, sans-serif',
						fontSize: '13px',
						fontWeight: 500,
						textTransform: 'none',
						backgroundColor: '#0070f3',
						borderRadius: '6px',
						padding: '8px 18px',
						'&:hover': { backgroundColor: '#005fd4' },
					}}
				>
					Decode
				</Button>
				<Button
					variant="outlined"
					onClick={clear}
					sx={{
						fontFamily: 'Inter, sans-serif',
						fontSize: '13px',
						fontWeight: 500,
						textTransform: 'none',
						color: '#64748b',
						borderColor: '#e2e8f0',
						borderRadius: '6px',
						padding: '8px 18px',
						'&:hover': { backgroundColor: '#f8fafc', borderColor: '#e2e8f0' },
					}}
				>
					Clear
				</Button>
			</div>
		</div>
	)
}