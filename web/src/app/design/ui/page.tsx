import type { ReactNode } from "react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Breadcrumb, BreadcrumbLink, BreadcrumbPage } from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { Checkbox, Radio, Switch } from "@/components/ui/checkbox";
import { Empty } from "@/components/ui/empty";
import * as Icons from "@/components/ui/icons";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Kbd } from "@/components/ui/kbd";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { Overlays } from "./overlays";

const Part = ({ name, children }: { name: string; children: ReactNode }) => (
  <section className="flex flex-col gap-3 border-t pt-3">
    <h2 className="text-xs text-faint">{name}</h2>
    <div className="flex flex-wrap items-center gap-3">{children}</div>
  </section>
);

const SURFACES = ["bg-frame", "bg-background", "bg-well", "bg-card", "bg-popover", "bg-muted", "bg-accent", "bg-secondary"];
const TINTS = ["bg-live-tint text-live", "bg-pass-tint text-pass", "bg-fail-tint text-fail", "bg-warn-tint text-warn"];
const FILLS = ["bg-trace", "bg-trace-dim", "bg-live", "bg-pass", "bg-fail", "bg-warn", "bg-line-strong", "bg-input"];
const ANSI = ["text-log", "text-ansi-red", "text-ansi-green", "text-ansi-yellow", "text-ansi-blue", "text-ansi-magenta", "text-ansi-cyan"];

export default function Page() {
  return (
    <>
      <h1 className="text-xl">3 runs failed, 1 job has nowhere to run</h1>
      <Part name="Type">
        <div className="flex flex-col gap-1">
          <p className="text-xl">Retry webhook deliveries with jitter, 3:24</p>
          <p className="text-lg">A retried delivery must not start a second run</p>
          <p className="text-base">Titles in the side panel, Illicit l1I 0O</p>
          <p className="text-sm">The default. Přílišžluťoučký kůň, Łódź, Größe</p>
          <p className="text-xs text-muted-foreground">Second lines and facts</p>
          <p className="font-mono text-xs">crates/intake/src/delivery.rs:214 0O l1I</p>
          <p className="text-2xs text-faint">0:30 1:00 1:30</p>
        </div>
      </Part>
      <Part name="Colour">
        {SURFACES.map((name) => (
          <div key={name} className={`rounded-md border p-3 ${name}`}>
            <p>{name.slice(3)}</p>
            <p className="text-muted-foreground">second</p>
            <p className="text-faint">faint</p>
          </div>
        ))}
        {TINTS.map((name) => (
          <div key={name} className={`rounded-md p-3 ${name}`}>
            {name.split(" ")[0]!.slice(3)}
          </div>
        ))}
        {FILLS.map((name) => (
          <div key={name} className="flex flex-col gap-1 text-2xs text-faint">
            <span className={`h-3 w-20 rounded-sm ${name}`} />
            {name.slice(3)}
          </div>
        ))}
        <p className="font-mono text-xs">
          {ANSI.map((name) => (
            <span key={name} className={`mr-3 ${name}`}>
              {name.slice(5)}
            </span>
          ))}
        </p>
      </Part>
      <Part name="Button">
        {(["primary", "secondary", "ghost", "danger", "danger-quiet"] as const).map((variant) => (
          <span key={variant} className="flex items-center gap-2">
            <Button variant={variant} size="sm">
              {variant}
            </Button>
            <Button variant={variant}>
              <Icons.RotateCcwIcon />
              {variant}
            </Button>
            <Button variant={variant} size="lg" disabled>
              {variant}
            </Button>
          </span>
        ))}
        <Button variant="ghost" size="icon-sm" aria-label="More">
          <Icons.EllipsisIcon />
        </Button>
      </Part>
      <Part name="Fields">
        <Label htmlFor="name">Name</Label>
        <Input id="name" placeholder="acme" className="max-w-48" />
        <Input aria-label="Wrong" aria-invalid defaultValue="acme!" className="max-w-48" />
        <Input aria-label="Large" large placeholder="you@example.test" className="max-w-48" />
        <InputGroup className="max-w-64">
          <Icons.SearchIcon />
          <InputGroupInput aria-label="Search" placeholder="Branch, pull request, commit" />
          <Kbd>/</Kbd>
        </InputGroup>
        <NativeSelect aria-label="Repository" defaultValue="all">
          <option value="all">All repositories</option>
          <option>acme/api</option>
        </NativeSelect>
        <Textarea aria-label="Reason" placeholder="Reason" className="max-w-64" />
        {["Off", "On"].map((name) => (
          <span key={name} className="flex items-center gap-3">
            <Checkbox aria-label={`Checkbox ${name}`} defaultChecked={name === "On"} />
            <Radio aria-label={`Radio ${name}`} name="radio" defaultChecked={name === "On"} />
            <Switch aria-label={`Switch ${name}`} defaultChecked={name === "On"} />
          </span>
        ))}
      </Part>
      <Part name="Overlays">
        <Overlays />
      </Part>
      <Part name="Breadcrumb, key, alert, skeleton">
        <Breadcrumb>
          <BreadcrumbLink href="/">Runs</BreadcrumbLink>
          <BreadcrumbPage>acme/api #482</BreadcrumbPage>
        </Breadcrumb>
        <span className="flex gap-1">
          <Kbd>G</Kbd>
          <Kbd>R</Kbd>
        </span>
        <Skeleton className="h-4 w-40" />
        <Alert variant="fail">
          <AlertTitle>The list could not be read</AlertTitle>
          <AlertDescription>The controller did not answer within 10 s.</AlertDescription>
        </Alert>
      </Part>
      <Part name="Table and empty">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Role</TableHead>
              <TableHead className="text-right">Used</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {["Dana Okafor", "Priya Raman", "Tomás Rivera"].map((name, i) => (
              <TableRow key={name} aria-selected={i === 1}>
                <TableCell className="font-medium">{name}</TableCell>
                <TableCell>Operator</TableCell>
                <TableCell className="text-right">{i * 734} MiB</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <Empty title="Nothing waits." action={<Button variant="primary">Add a worker</Button>}>
          A job that waits more than a moment is listed here with its reason.
        </Empty>
      </Part>
      <Part name="Icons">
        {Object.entries(Icons).map(([name, Icon]) => (
          <span key={name} title={name}>
            <Icon />
          </span>
        ))}
      </Part>
    </>
  );
}
