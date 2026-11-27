const $ = (id) => document.getElementById(id)

const el = (tag, attrs, ...kids) => {
	const node = document.createElement(tag)
	for (const [k, v] of Object.entries(attrs ?? {})) {
		if (v == null || v === false) continue
		if (k.startsWith('on')) node.addEventListener(k.slice(2), v)
		else if (k === 'class') node.className = v
		else node.setAttribute(k, v)
	}
	for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) node.append(kid instanceof Node ? kid : String(kid))
	return node
}

const iso = (ts) => (Number.isFinite(ts) ? new Date(ts).toISOString() : '-')

const flash = (button, label, text) => {
	button.textContent = text
	setTimeout(() => { button.textContent = label }, 1500)
}

const copyButton = (label, text) => {
	const button = el('button', null, label)
	button.addEventListener('click', async () => {
		await navigator.clipboard.writeText(text)
		flash(button, label, 'Copied')
	})
	return button
}

const kv = (pairs) => el('dl', { class: 'kv' }, pairs.flatMap(([k, v]) => [el('dt', null, k), el('dd', null, v)]))

const table = (headers, rows) =>
	el('div', { class: 'wrap' }, el('table', null,
		el('thead', null, el('tr', null, headers.map((h) => el('th', null, h)))),
		el('tbody', null, rows.map((r) => el('tr', null, r.map((c) => el('td', null, c)))))
	))

const valueNode = (value) => {
	if (typeof value !== 'object' || value === null) return String(value)
	if (value.packages) {
		return el('div', null,
			value.packages.map((p) => el('div', null, `package ${p.name}, version ${p.version}`)),
			value.signatureDigests.map((d) => el('div', { class: 'muted' }, `signing certificate SHA-256 ${d}`))
		)
	}
	return el('div', null, Object.entries(value).map(([k, v]) => el('div', null, `${k}: ${v}`)))
}

const authTable = (list) =>
	list.length
		? table(['Tag', 'Name', 'Value'], list.map((a) => [String(a.tag), a.name, valueNode(a.value)]))
		: el('p', { class: 'muted' }, 'empty')

// red marks a problem, anything else stays neutral
const mark = (bad, text) => (bad ? el('b', { class: 'bad' }, text) : String(text))

const rootOfTrustOf = (key) => key?.hardwareEnforced.find((a) => a.name === 'rootOfTrust')?.value ?? key?.softwareEnforced.find((a) => a.name === 'rootOfTrust')?.value

const securityOf = (key) => {
	if (!key) return 'unknown'
	const software = [key.attestationSecurityLevel, key.keymasterSecurityLevel].filter((l) => l === 'Software').length
	return software === 2 ? 'Software' : software === 1 ? 'Mixed' : 'Hardware'
}

// A trigger bar plus the content that is shown when it is open.
const certBlock = (c, i, refTs) => {
	const exts = c.extensionList
	return el('div', { class: `cert ${i > 0 ? 'collapsed' : ''}` },
		el('div', { class: 'cert-head' },
			el('b', null, `${i + 1}. ${c.role}`),
			c.expired ? el('span', { class: 'tag red' }, 'EXPIRED') : null,
			c.notYetValid ? el('span', { class: 'tag red' }, 'NOT YET VALID') : null,
			c.selfIssued ? el('span', { class: 'tag' }, 'self-issued') : null
		),
		el('div', null, `subject: ${c.subjectText}`),
		el('div', null, `issuer: ${c.issuerText}`),
		el('div', null, `serial: ${c.serial} `, copyButton('Copy', c.serial)),
		el('div', null, `valid: ${iso(c.notBefore)} to ${iso(c.notAfter)}  (checked against ${iso(refTs)})`),
		el('div', null, `X.509 v${c.version}, signature ${c.signatureAlgorithm}, public key ${c.publicKey}, ${c.bytes} bytes`),
		exts.length ? table(['Extension OID', 'Name', 'Critical', 'Value'], exts.map((e) => [e.oid, e.name || '-', e.critical ? 'yes' : 'no', e.summary])) : el('div', { class: 'muted' }, 'no extensions')
	)
}

const bootRows = (rot) =>
	rot
		? [
			['Verified boot state', mark(rot.verifiedBootState !== 'Verified', rot.verifiedBootState ?? '-')],
			['Device locked', mark(rot.deviceLocked === false, String(rot.deviceLocked))],
			['Verified boot key', rot.verifiedBootKey ?? '-'],
			rot.verifiedBootHash ? ['Verified boot hash', rot.verifiedBootHash] : null
		].filter(Boolean)
		: [['Verified boot', mark(true, 'rootOfTrust is not in either authorization list')]]

const referenceTime = () => {
	if ($('refMode').value === 'now') return Date.now()
	const parsed = Date.parse($('refDate').value)
	return Number.isNaN(parsed) ? null : parsed
}

const panel = (title, ...body) => el('section', { class: 'panel' }, el('h2', null, title), body)

const render = (r, refTs) => {
	const key = r.key
	const security = securityOf(key)

	const summary = panel('Summary',
		el('div', { class: 'verdict' },
			el('div', { class: `stamp ${security === 'Hardware' ? '' : 'fail'}` }, el('div', { class: 'num' }, security), el('div', { class: 'label' }, 'security level')),
			el('div', { class: 'stamp' }, el('div', { class: 'num' }, r.hasOid ? 'RKP' : 'No OID'), el('div', { class: 'label' }, 'ProvisioningInfo (...30)')),
			el('div', { class: 'stamp' }, el('div', { class: 'num' }, String(r.count)), el('div', { class: 'label' }, 'certificates'))
		),
		el('div', { class: 'row' }, copyButton('Copy normalized object', r.objectText), copyButton('Copy decoded JSON', JSON.stringify(r, null, 2)))
	)

	const boot = panel('Device boot status', kv(bootRows(rootOfTrustOf(key))))

	const keySection = key
		? panel('Key description (extension 1.3.6.1.4.1.11129.2.1.17)',
			kv([
				['Attestation version', String(key.attestationVersion)],
				['Attestation security level', mark(key.attestationSecurityLevel === 'Software', key.attestationSecurityLevel)],
				['Keymaster / KeyMint version', String(key.keymasterVersion)],
				['Keymaster security level', mark(key.keymasterSecurityLevel === 'Software', key.keymasterSecurityLevel)],
				['Attestation challenge', el('div', null, key.challengeText || key.challengeHex, ' ', copyButton('Copy', key.challengeText || key.challengeHex), key.challengeText ? el('div', { class: 'muted' }, key.challengeHex) : null)],
				['Unique id', key.uniqueIdHex || 'empty'],
				['Chain signer', mark(r.signer === 'Software attestation root', r.signer)],
				['ProvisioningInfo OID (...30)', r.hasOid ? `present on the ${r.oidRole} certificate (RKP)` : 'absent (not RKP)']
			]),
			el('h3', null, 'Software enforced'),
			authTable(key.softwareEnforced),
			el('h3', null, 'Hardware (TEE / StrongBox) enforced'),
			authTable(key.hardwareEnforced)
		)
		: panel('Key description', el('p', { class: 'bad' }, 'The first certificate has no key attestation extension.'))

	const certs = panel('Certificates and serial numbers', r.certs.map((c, i) => certBlock(c, i, refTs)))

	$('output').replaceChildren(summary, boot, keySection, certs)
}

const decode = () => {
	const refTs = referenceTime()
	$('message').className = 'status'
	if (refTs == null) {
		$('message').className = 'status error'
		$('message').textContent = 'The reference date is not a valid date.'
		return
	}
	try {
		const r = AttDecoder.inspectObject($('input').value, refTs)
		$('message').textContent = `decoded ${r.count} certificates`
		render(r, refTs)
	} catch (err) {
		$('output').replaceChildren()
		$('message').className = 'status error'
		$('message').textContent = `could not decode: ${err.message}`
	}
}

// Input from the URL: #object=... (preferred) or ?object=...
// The fragment is never sent to a server, so it has no request-line length limit.
const param = (part) => {
	const m = part.match(/(?:^|[?&#])object=([^&]*)/)
	if (!m) return null
	try { return decodeURIComponent(m[1]) } catch { return m[1] }
}

const loadFromUrl = () => {
	const value = param(location.hash) ?? param(location.search)
	if (!value) return
	$('input').value = value
	decode()
}

$('decodeBtn').addEventListener('click', decode)

$('clearBtn').addEventListener('click', () => {
	$('input').value = ''
	$('output').replaceChildren()
	$('message').textContent = ''
	history.replaceState(null, '', location.href.split(/[?#]/)[0])
})

$('linkBtn').addEventListener('click', async () => {
	const value = $('input').value.trim()
	if (!value) return
	const url = `${location.href.split(/[?#]/)[0]}#object=${encodeURIComponent(value)}`
	await navigator.clipboard.writeText(url)
	flash($('linkBtn'), 'Copy link', `Copied (${url.length.toLocaleString()} chars)`)
})

$('refMode').addEventListener('change', () => {
	const custom = $('refMode').value === 'custom'
	$('refDate').classList.toggle('hidden', !custom)
	if (custom && !$('refDate').value) {
		const now = new Date()
		now.setMinutes(now.getMinutes() - now.getTimezoneOffset())
		$('refDate').value = now.toISOString().slice(0, 16)
	}
	if ($('input').value.trim()) decode()
})
$('refDate').addEventListener('change', decode)
$('input').addEventListener('paste', () => setTimeout(decode, 0))

// Press a bar to show / hide what is under it.
$('output').addEventListener('click', (ev) => {
	const bar = ev.target.closest('.panel > h2, .cert-head')
	if (bar) bar.parentElement.classList.toggle('collapsed')
})

window.addEventListener('hashchange', loadFromUrl)
loadFromUrl()
