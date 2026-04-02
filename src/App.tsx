import { ThemeProvider, createTheme } from '@mui/material/styles'
import CssBaseline from '@mui/material/CssBaseline'
import Header from '@/components/Header'
import AttestationInput from '@/components/AttestationInput'
import AttestationOutput from '@/components/AttestationOutput'
import styles from './App.module.css'

const theme = createTheme({
	typography: { fontFamily: "'system-ui', sans-serif" },
	components: {
		MuiButton: { defaultProps: { disableElevation: true } }
	}
})

export default function App() {
	return (
		<ThemeProvider theme={theme}>
			<CssBaseline />
			<div className={styles.app}>
				<Header />
				<main className={styles.container}>
					<AttestationInput />
					<AttestationOutput />
				</main>
			</div>
		</ThemeProvider>
	)
}
