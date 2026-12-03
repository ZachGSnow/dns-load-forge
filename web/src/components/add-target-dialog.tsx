import { SaveIcon } from "lucide-react"
import * as React from "react"
import { toast } from "sonner"

import { useRun } from "@/components/run-context"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { addTarget } from "@/lib/resources"
import {
  BLOCK_CATEGORIES,
  DEFAULT_PORT,
  EMPTY_FORM,
  TRANSPORT_CHOICES,
  fileName,
  toEntry,
  type FormErrors,
  type FormTransport,
  type TargetForm,
} from "@/lib/target-form"

const CATEGORY_NAMES: Record<string, string> = {
  block_ads: "Ads",
  block_malware: "Malware",
  block_phishing: "Phishing",
  block_adult: "Adult content",
}

const KIND_HINT: Record<TargetForm["kind"], string> = {
  appliance:
    "A filter in front of your own network. Internal names such as corp.local are expected to resolve.",
  public:
    "A shared cloud resolver. NXDOMAIN for internal names is expected, and a run above 100 qps needs --allow-public-target.",
}

/**
 * Describe a filter and save it in the targets file, where it stays for the
 * next start.  The new target is selected for the next run.
 */
export function AddTargetDialog({ children }: { children: React.ReactNode }) {
  const run = useRun()
  const [open, setOpen] = React.useState(false)
  // Kept when the dialog is closed by accident; cleared once a target is saved.
  const [form, setForm] = React.useState<TargetForm>(EMPTY_FORM)
  const [errors, setErrors] = React.useState<FormErrors>({})
  const [problem, setProblem] = React.useState("")
  const [busy, setBusy] = React.useState(false)

  const set = <K extends keyof TargetForm>(key: K, value: TargetForm[K]) => {
    setForm((current) => ({ ...current, [key]: value }))
    setErrors((current) => ({ ...current, [key]: undefined }))
    setProblem("")
  }

  const toggleBlock = (category: string, on: boolean) =>
    set(
      "blocks",
      on
        ? [...form.blocks, category]
        : form.blocks.filter((item) => item !== category)
    )

  const save = async (event: React.FormEvent) => {
    event.preventDefault()
    const { entry, errors: found } = toEntry(form)
    setErrors(found)
    if (!entry) return
    setBusy(true)
    const result = await addTarget(entry)
    setBusy(false)
    if (!result.ok) {
      // The server's reasons are sentence fragments; the form shows a sentence.
      const reason = result.message
      setProblem(reason.charAt(0).toUpperCase() + reason.slice(1))
      return
    }
    await run.refreshTargets()
    run.setTarget(entry.name)
    toast.success(`${result.message} It is selected for the next run.`)
    setForm(EMPTY_FORM)
    setOpen(false)
  }

  const doh = form.transport === "https"
  const file = fileName(run.savedTo) || "the targets file"

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        setErrors({})
        setProblem("")
      }}
    >
      <DialogTrigger asChild>{children}</DialogTrigger>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <form onSubmit={(event) => void save(event)} noValidate>
          <DialogHeader className="mb-5">
            <DialogTitle>Add a target</DialogTitle>
            <DialogDescription>
              Describe the filter to test. It is saved in{" "}
              <span className="font-mono" title={run.savedTo}>
                {file}
              </span>{" "}
              and offered every time the tool starts there.
            </DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field data-invalid={!!errors.name || undefined}>
              <FieldLabel htmlFor="new-target-name">Name</FieldLabel>
              <Input
                id="new-target-name"
                placeholder="Office DNS filter"
                autoComplete="off"
                maxLength={63}
                value={form.name}
                aria-invalid={!!errors.name || undefined}
                onChange={(event) => set("name", event.target.value)}
              />
              <FieldError>{errors.name}</FieldError>
            </Field>
            <Field>
              <FieldLabel htmlFor="new-target-transport">
                Reached over
              </FieldLabel>
              <Select
                value={form.transport}
                onValueChange={(value) =>
                  set("transport", value as FormTransport)
                }
              >
                <SelectTrigger id="new-target-transport" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {TRANSPORT_CHOICES.map((choice) => (
                    <SelectItem key={choice.value} value={choice.value}>
                      {choice.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            {doh ? (
              <>
                <Field data-invalid={!!errors.url || undefined}>
                  <FieldLabel htmlFor="new-target-url">URL</FieldLabel>
                  <Input
                    id="new-target-url"
                    className="font-mono"
                    placeholder="https://dns.example.com/dns-query"
                    autoComplete="off"
                    value={form.url}
                    aria-invalid={!!errors.url || undefined}
                    onChange={(event) => set("url", event.target.value)}
                  />
                  <FieldDescription>
                    As the filter publishes it.
                  </FieldDescription>
                  <FieldError>{errors.url}</FieldError>
                </Field>
                <Field>
                  <FieldLabel htmlFor="new-target-connect">
                    Connect to (optional)
                  </FieldLabel>
                  <Input
                    id="new-target-connect"
                    className="font-mono"
                    placeholder="10.0.0.53"
                    autoComplete="off"
                    value={form.server}
                    onChange={(event) => set("server", event.target.value)}
                  />
                  <FieldDescription>
                    The filter&apos;s address, so reaching it does not depend on
                    the DNS being tested.
                  </FieldDescription>
                </Field>
              </>
            ) : (
              <div className="grid grid-cols-[minmax(0,1fr)_7rem] items-start gap-3">
                <Field data-invalid={!!errors.server || undefined}>
                  <FieldLabel htmlFor="new-target-server">Server</FieldLabel>
                  <Input
                    id="new-target-server"
                    className="font-mono"
                    placeholder="10.0.0.53"
                    autoComplete="off"
                    value={form.server}
                    aria-invalid={!!errors.server || undefined}
                    onChange={(event) => set("server", event.target.value)}
                  />
                  <FieldError>{errors.server}</FieldError>
                </Field>
                <Field data-invalid={!!errors.port || undefined}>
                  <FieldLabel htmlFor="new-target-port">Port</FieldLabel>
                  <Input
                    id="new-target-port"
                    className="font-mono"
                    inputMode="numeric"
                    placeholder={String(DEFAULT_PORT[form.transport])}
                    value={form.port}
                    aria-invalid={!!errors.port || undefined}
                    onChange={(event) => set("port", event.target.value)}
                  />
                  <FieldError>{errors.port}</FieldError>
                </Field>
              </div>
            )}
            {form.transport === "tls" ? (
              <Field>
                <FieldLabel htmlFor="new-target-tls-name">
                  Certificate name (optional)
                </FieldLabel>
                <Input
                  id="new-target-tls-name"
                  className="font-mono"
                  placeholder="dns.example.com"
                  autoComplete="off"
                  value={form.tlsName}
                  onChange={(event) => set("tlsName", event.target.value)}
                />
                <FieldDescription>
                  The name on its certificate, when the server is an address.
                </FieldDescription>
              </Field>
            ) : null}
            <FieldSet>
              <FieldLegend variant="label">Kind</FieldLegend>
              <ToggleGroup
                type="single"
                variant="outline"
                className="w-full"
                aria-label="Kind"
                value={form.kind}
                onValueChange={(value) =>
                  value && set("kind", value as TargetForm["kind"])
                }
              >
                <ToggleGroupItem value="appliance" className="flex-1">
                  Appliance
                </ToggleGroupItem>
                <ToggleGroupItem value="public" className="flex-1">
                  Public resolver
                </ToggleGroupItem>
              </ToggleGroup>
              <FieldDescription>{KIND_HINT[form.kind]}</FieldDescription>
            </FieldSet>
            <FieldSet>
              <FieldLegend variant="label">Expected to block</FieldLegend>
              <div className="grid grid-cols-2 gap-3">
                {BLOCK_CATEGORIES.map((category) => (
                  <Field key={category} orientation="horizontal">
                    <Checkbox
                      id={`new-target-${category}`}
                      checked={form.blocks.includes(category)}
                      onCheckedChange={(value) =>
                        toggleBlock(category, value === true)
                      }
                    />
                    <FieldLabel
                      htmlFor={`new-target-${category}`}
                      className="font-normal"
                    >
                      {CATEGORY_NAMES[category]}
                    </FieldLabel>
                  </Field>
                ))}
              </div>
              <FieldDescription>
                Categories left out are still sent, but not judged. Leave them
                all out for an unfiltered baseline.
              </FieldDescription>
            </FieldSet>
            <Field>
              <FieldLabel htmlFor="new-target-block-page">
                Block page addresses (optional)
              </FieldLabel>
              <Input
                id="new-target-block-page"
                className="font-mono"
                placeholder="192.0.2.10, 198.51.100.0/24"
                autoComplete="off"
                value={form.blockPage}
                onChange={(event) => set("blockPage", event.target.value)}
              />
              <FieldDescription>
                What it answers a blocked name with, besides 0.0.0.0 and
                NXDOMAIN. Look up a name it blocks to find out.
              </FieldDescription>
            </Field>
            <Field data-invalid={!!errors.notes || undefined}>
              <FieldLabel htmlFor="new-target-notes">
                Notes (optional)
              </FieldLabel>
              <Textarea
                id="new-target-notes"
                rows={2}
                placeholder="Where it sits and what its policy covers"
                value={form.notes}
                aria-invalid={!!errors.notes || undefined}
                onChange={(event) => set("notes", event.target.value)}
              />
              <FieldError>{errors.notes}</FieldError>
            </Field>
            <FieldError>{problem}</FieldError>
          </FieldGroup>
          <DialogFooter className="mt-6">
            <DialogClose asChild>
              <Button type="button" variant="outline">
                Cancel
              </Button>
            </DialogClose>
            <Button type="submit" disabled={busy}>
              {busy ? <Spinner /> : <SaveIcon />}
              Save target
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
