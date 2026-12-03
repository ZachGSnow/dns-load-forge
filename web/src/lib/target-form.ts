import type { NewTarget } from "@/lib/schema"

/** The categories a target can be expected to block (BLOCK_CATEGORIES in targets.py). */
export const BLOCK_CATEGORIES = [
  "block_ads",
  "block_malware",
  "block_phishing",
  "block_adult",
] as const

export type FormTransport = "udp" | "tcp" | "tls" | "https"

export const TRANSPORT_CHOICES: { value: FormTransport; label: string }[] = [
  { value: "udp", label: "DNS (UDP)" },
  { value: "tcp", label: "DNS over TCP" },
  { value: "tls", label: "DNS over TLS" },
  { value: "https", label: "DNS over HTTPS" },
]

/** The port each transport uses unless told otherwise (DEFAULT_PORTS in spec.py). */
export const DEFAULT_PORT: Record<FormTransport, number> = {
  udp: 53,
  tcp: 53,
  tls: 853,
  https: 443,
}

export interface TargetForm {
  name: string
  transport: FormTransport
  /** The address or host name; for DNS over HTTPS, the address to connect to. */
  server: string
  /** Blank means the transport's usual port. */
  port: string
  /** DNS over TLS: the certificate's name, when the server is an address. */
  tlsName: string
  /** DNS over HTTPS: the URL as the filter publishes it. */
  url: string
  kind: "appliance" | "public"
  blocks: string[]
  /** Block page addresses and networks, separated by commas or spaces. */
  blockPage: string
  notes: string
}

export const EMPTY_FORM: TargetForm = {
  name: "",
  transport: "udp",
  server: "",
  port: "",
  tlsName: "",
  url: "",
  kind: "appliance",
  blocks: [...BLOCK_CATEGORIES],
  blockPage: "",
  notes: "",
}

/** Mirrors _NAME_RE in targets.py. */
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._:+()/-]{0,62}$/

export const NOTES_LIMIT = 500

export type FormErrors = Partial<Record<keyof TargetForm, string>>

/** The last part of a path, from Windows or POSIX: "targets.json". */
export function fileName(path: string): string {
  return path.split(/[\\/]/).pop() ?? ""
}

/** Block page addresses split into single addresses and networks, without repeats. */
export function splitAddresses(text: string): {
  ips: string[]
  cidrs: string[]
} {
  const items = [
    ...new Set(
      text
        .split(/[\s,;]+/)
        .map((item) => item.trim())
        .filter(Boolean)
    ),
  ]
  return {
    ips: items.filter((item) => !item.includes("/")),
    cidrs: items.filter((item) => item.includes("/")),
  }
}

/**
 * The entry the form describes, or what to fix first.  The server checks the
 * entry again, as strictly as it checks the targets file; this catches the
 * obvious before a round trip.
 */
export function toEntry(form: TargetForm): {
  entry?: NewTarget
  errors: FormErrors
} {
  const errors: FormErrors = {}
  const name = form.name.trim()
  if (!name) errors.name = "Give the target a name."
  else if (!NAME_RE.test(name))
    errors.name =
      "Use up to 63 letters, digits, spaces or . _ : + ( ) / -, starting with a letter or digit."

  const doh = form.transport === "https"
  const server = form.server.trim()
  const url = form.url.trim()
  if (doh) {
    if (!url) errors.url = "Give the DNS over HTTPS URL."
    else if (!/^https:\/\/\S+$/i.test(url))
      errors.url = "Use the full URL, starting with https://"
  } else if (!server) {
    errors.server = "Give the server's address or host name."
  }

  let port: number | undefined
  if (!doh && form.port.trim()) {
    port = Number(form.port.trim())
    if (!Number.isInteger(port) || port < 1 || port > 65535)
      errors.port = "Use a port from 1 to 65535, or leave it blank."
  }

  const notes = form.notes.trim()
  if (notes.length > NOTES_LIMIT)
    errors.notes = `Keep notes under ${NOTES_LIMIT} characters.`

  if (Object.keys(errors).length) return { errors }

  const { ips, cidrs } = splitAddresses(form.blockPage)
  const entry: NewTarget = {
    name,
    kind: form.kind,
    blocks: BLOCK_CATEGORIES.filter((c) => form.blocks.includes(c)),
  }
  if (doh) {
    entry.url = url
    if (server) entry.server = server
  } else {
    entry.server = server
    entry.transport = form.transport as NewTarget["transport"]
    if (port !== undefined) entry.port = port
    if (form.transport === "tls" && form.tlsName.trim())
      entry.tls_name = form.tlsName.trim()
  }
  if (ips.length) entry.sinkhole_ips = ips
  if (cidrs.length) entry.sinkhole_cidrs = cidrs
  if (notes) entry.notes = notes
  return { entry, errors }
}
