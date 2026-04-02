import { create } from 'zustand'
import type { DecodedAttestation } from '@/types/attestation'
import { decodeAttestationObject } from '@/lib/decoder'

// Zustand stores are defined with create<StateShape>(). You pass a function
// that receives set (update state) and get (read current state), and returns
// the initial state + all actions. Components subscribe via useAttestationStore()
// and only re-render when the slice they select actually changes.

interface AttestationState {
	input: string
	result: DecodedAttestation | null
	error: string | null
	setInput: (input: string) => void
	decode: () => void
	clear: () => void
}

export const useAttestationStore = create<AttestationState>((set, get) => ({
	input: '',
	result: null,
	error: null,

	setInput: (input) => set({ input }),

	decode: () => {
		const { input } = get()
		if (!input.trim()) return
		try {
			const result = decodeAttestationObject(input)
			set({ result, error: null })
		} catch (e) {
			set({ result: null, error: (e as Error).message })
		}
	},

	clear: () => set({ input: '', result: null, error: null })
}))
