import { describe, expect, it } from "vitest"

import {
  BLOCK_CATEGORIES,
  EMPTY_FORM,
  splitAddresses,
  toEntry,
  type TargetForm,
} from "@/lib/target-form"

const form = (fields: Partial<TargetForm>): TargetForm => ({
  ...EMPTY_FORM,
  ...fields,
})

describe("the add-target form", () => {
  it("sends a plain DNS target with only what was filled in", () => {
    expect(
      toEntry(form({ name: " Office filter ", server: "10.0.0.53" }))
    ).toEqual({
      entry: {
        name: "Office filter",
        server: "10.0.0.53",
        transport: "udp",
        kind: "appliance",
        blocks: [...BLOCK_CATEGORIES],
      },
      errors: {},
    })
  })

  it("sends DNS over HTTPS as its URL, with the address to connect to if given", () => {
    const { entry } = toEntry(
      form({
        name: "Office DoH",
        transport: "https",
        url: "https://dns.example.com/dns-query",
        server: "10.0.0.53",
        port: "8443",
        kind: "public",
      })
    )
    expect(entry).toEqual({
      name: "Office DoH",
      url: "https://dns.example.com/dns-query",
      server: "10.0.0.53",
      kind: "public",
      blocks: [...BLOCK_CATEGORIES],
    })
  })

  it("keeps the certificate name and port for DNS over TLS", () => {
    const { entry } = toEntry(
      form({
        name: "Office DoT",
        transport: "tls",
        server: "10.0.0.53",
        port: "8853",
        tlsName: "dns.example.com",
      })
    )
    expect(entry).toMatchObject({
      transport: "tls",
      port: 8853,
      tls_name: "dns.example.com",
    })
  })

  it("keeps the categories in their usual order and allows none", () => {
    expect(
      toEntry(
        form({
          name: "x",
          server: "10.0.0.1",
          blocks: ["block_adult", "block_ads"],
        })
      ).entry?.blocks
    ).toEqual(["block_ads", "block_adult"])
    expect(
      toEntry(form({ name: "Baseline", server: "10.0.0.1", blocks: [] })).entry
        ?.blocks
    ).toEqual([])
  })

  it("splits block page addresses into addresses and networks", () => {
    expect(
      splitAddresses("146.112.61.104, 146.112.61.0/24\n::1  146.112.61.104;")
    ).toEqual({ ips: ["146.112.61.104", "::1"], cidrs: ["146.112.61.0/24"] })
    const { entry } = toEntry(
      form({ name: "x", server: "10.0.0.1", blockPage: "10.9.9.9 10.9.0.0/16" })
    )
    expect(entry).toMatchObject({
      sinkhole_ips: ["10.9.9.9"],
      sinkhole_cidrs: ["10.9.0.0/16"],
    })
  })

  it("says what to fix before anything is sent", () => {
    expect(toEntry(form({})).errors).toEqual({
      name: "Give the target a name.",
      server: "Give the server's address or host name.",
    })
    expect(
      Object.keys(
        toEntry(form({ name: "-bad", server: "10.0.0.1", port: "70000" }))
          .errors
      )
    ).toEqual(["name", "port"])
    expect(
      toEntry(form({ name: "x", transport: "https", url: "dns.example.com" }))
        .errors.url
    ).toMatch(/https:\/\//)
    expect(
      toEntry(form({ name: "x", server: "10.0.0.1", notes: "n".repeat(501) }))
        .errors.notes
    ).toBeTruthy()
  })
})
