import { PlusIcon, ServerIcon, Trash2Icon } from "lucide-react"
import * as React from "react"
import { toast } from "sonner"

import { AddTargetDialog } from "@/components/add-target-dialog"
import { useRun } from "@/components/run-context"
import { TransportBadge } from "@/components/transport-badge"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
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
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import { Spinner } from "@/components/ui/spinner"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { DEMO } from "@/lib/api"
import { removeTarget } from "@/lib/resources"
import type { Target } from "@/lib/schema"
import { BLOCK_CATEGORIES, fileName } from "@/lib/target-form"
import { endpointOf } from "@/lib/transport"

const SHORT_CATEGORY: Record<string, string> = {
  block_ads: "ads",
  block_malware: "malware",
  block_phishing: "phishing",
  block_adult: "adult",
}

function sourceOf(target: Target): NonNullable<Target["source"]> {
  return target.source ?? (target.builtin ? "builtin" : "session")
}

function Blocks({ target }: { target: Target }) {
  const blocks = target.blocks ?? [...BLOCK_CATEGORIES]
  if (!blocks.length)
    return <span className="text-muted-foreground">nothing (a baseline)</span>
  if (BLOCK_CATEGORIES.every((category) => blocks.includes(category)))
    return (
      <Badge variant="secondary" className="font-normal">
        every category
      </Badge>
    )
  return (
    <div className="flex flex-wrap gap-1">
      {blocks.map((category) => (
        <Badge key={category} variant="secondary" className="font-normal">
          {SHORT_CATEGORY[category] ?? category}
        </Badge>
      ))}
    </div>
  )
}

function RemoveTarget({ target, file }: { target: Target; file: string }) {
  const run = useRun()
  const [open, setOpen] = React.useState(false)
  const [busy, setBusy] = React.useState(false)
  const remove = async () => {
    setBusy(true)
    const result = await removeTarget(target.name)
    setBusy(false)
    setOpen(false)
    if (result.ok) {
      toast.success(result.message)
      void run.refreshTargets()
    } else toast.error(result.message)
  }
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Tooltip>
        <TooltipTrigger asChild>
          <DialogTrigger asChild>
            <Button
              variant="ghost"
              size="icon-sm"
              aria-label={`Remove ${target.name}`}
              disabled={DEMO}
            >
              <Trash2Icon />
            </Button>
          </DialogTrigger>
        </TooltipTrigger>
        <TooltipContent>Remove</TooltipContent>
      </Tooltip>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Remove {target.name}?</DialogTitle>
          <DialogDescription>
            It is taken out of {file}. A run already under way keeps going, and
            past runs against it stay in the comparison.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline">Cancel</Button>
          </DialogClose>
          <Button
            variant="destructive"
            disabled={busy}
            onClick={() => void remove()}
          >
            {busy ? <Spinner /> : <Trash2Icon />}
            Remove
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function TargetsTable({
  targets,
  file,
}: {
  targets: Target[]
  /** Set for saved targets, which can be removed from this file. */
  file?: string
}) {
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Name</TableHead>
          <TableHead>Endpoint</TableHead>
          <TableHead>Kind</TableHead>
          <TableHead>Expected to block</TableHead>
          {file ? (
            <TableHead className="w-0">
              <span className="sr-only">Remove</span>
            </TableHead>
          ) : null}
        </TableRow>
      </TableHeader>
      <TableBody>
        {targets.map((target) => (
          <TableRow key={target.name}>
            <TableCell className="max-w-96 min-w-48 whitespace-normal">
              <div className="font-medium">{target.name}</div>
              {target.notes ? (
                <div className="line-clamp-2 text-xs text-muted-foreground">
                  {target.notes}
                </div>
              ) : null}
            </TableCell>
            <TableCell>
              <div className="flex items-center gap-2">
                <TransportBadge transport={target.transport} />
                <span className="font-mono text-xs">{endpointOf(target)}</span>
              </div>
            </TableCell>
            <TableCell className="text-muted-foreground">
              {target.kind === "public" ? "public resolver" : "appliance"}
            </TableCell>
            <TableCell>
              <Blocks target={target} />
            </TableCell>
            {file ? (
              <TableCell className="text-right">
                <RemoveTarget target={target} file={file} />
              </TableCell>
            ) : null}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/** The filters to test: saved ones to add and remove, and the rest to read. */
export function TargetsPage() {
  const run = useRun()
  const saved = run.targets.filter((t) => sourceOf(t) === "saved")
  const session = run.targets.filter((t) => sourceOf(t) === "session")
  const builtin = run.targets.filter((t) => sourceOf(t) === "builtin")
  const file = fileName(run.savedTo)

  return (
    <div className="flex flex-col gap-4 lg:gap-6">
      <Card>
        <CardHeader>
          <CardTitle>Your targets</CardTitle>
          <CardDescription>
            {run.savedTo ? (
              <>
                Saved in{" "}
                <span className="font-mono" title={run.savedTo}>
                  {file}
                </span>
                , so they are offered every time the tool starts there.
              </>
            ) : (
              "This session has no targets file, so targets cannot be saved."
            )}
          </CardDescription>
          <CardAction>
            <AddTargetDialog>
              <Button size="sm" disabled={!run.savedTo || DEMO}>
                <PlusIcon />
                Add target
              </Button>
            </AddTargetDialog>
          </CardAction>
        </CardHeader>
        <CardContent>
          {saved.length ? (
            <TargetsTable targets={saved} file={file} />
          ) : (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <ServerIcon />
                </EmptyMedia>
                <EmptyTitle>No targets of your own yet</EmptyTitle>
                <EmptyDescription>
                  Add the filter you want to test: where it is, how it is
                  reached and what it should block.
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          )}
        </CardContent>
      </Card>
      {session.length ? (
        <Card>
          <CardHeader>
            <CardTitle>This session</CardTitle>
            <CardDescription>
              From how the dashboard was started: the simulated appliance, or a
              server named on the command line. They go when it closes.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <TargetsTable targets={session} />
          </CardContent>
        </Card>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>Built in</CardTitle>
          <CardDescription>
            Well-known public filters to compare yours with. Each describes the
            service&apos;s published behaviour; check it against the
            service&apos;s current documentation before relying on a verdict.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <TargetsTable targets={builtin} />
        </CardContent>
      </Card>
    </div>
  )
}
