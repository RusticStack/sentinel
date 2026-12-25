"use client";
import { AlertDialog, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogTitle, AlertDialogTrigger } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { EllipsisIcon } from "@/components/ui/icons";
import { Popover, PopoverContent, PopoverDescription, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Toaster, toast } from "@/components/ui/toast";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

const NAMES = ["acme/api", "acme/web", "acme/mobile"];

export function Overlays() {
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" aria-label="More" />}>
          <EllipsisIcon />
        </DropdownMenuTrigger>
        <DropdownMenuContent>
          <DropdownMenuGroup>
            <DropdownMenuLabel>This run</DropdownMenuLabel>
            <DropdownMenuItem>
              Run failed jobs again <DropdownMenuShortcut>R</DropdownMenuShortcut>
            </DropdownMenuItem>
            <DropdownMenuItem disabled>Copy for an agent</DropdownMenuItem>
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          <DropdownMenuCheckboxItem value="wrap" defaultChecked>Wrap lines</DropdownMenuCheckboxItem>
          <DropdownMenuSub>
            <DropdownMenuSubTrigger>Theme</DropdownMenuSubTrigger>
            <DropdownMenuSubContent>
              <DropdownMenuItem>Dark</DropdownMenuItem>
            </DropdownMenuSubContent>
          </DropdownMenuSub>
          <DropdownMenuItem danger>Cancel run</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <Popover>
        <PopoverTrigger render={<Button />}>Popover</PopoverTrigger>
        <PopoverContent>
          <PopoverTitle>Waited 26 s</PopoverTitle>
          <PopoverDescription>No worker had 12 free cores.</PopoverDescription>
        </PopoverContent>
      </Popover>
      <Dialog>
        <DialogTrigger render={<Button />}>Dialog</DialogTrigger>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add a secret</DialogTitle>
            <DialogDescription>It is written once and never shown again.</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <DialogClose render={<Button />}>Cancel</DialogClose>
            <Button variant="primary">Add secret</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <AlertDialog>
        <AlertDialogTrigger render={<Button variant="danger-quiet" />}>Delete secret</AlertDialogTrigger>
        <AlertDialogContent>
          <DialogHeader>
            <AlertDialogTitle>Delete NPM_TOKEN?</AlertDialogTitle>
            <AlertDialogDescription>Jobs that read it will fail from their next run on.</AlertDialogDescription>
          </DialogHeader>
          <DialogFooter>
            <AlertDialogCancel />
            <Button variant="danger">Delete secret</Button>
          </DialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <Sheet>
        <SheetTrigger render={<Button />}>Sheet</SheetTrigger>
        <SheetContent className="p-4">
          <SheetTitle>Places</SheetTitle>
        </SheetContent>
      </Sheet>
      <Tooltip>
        <TooltipTrigger render={<Button />}>Tooltip</TooltipTrigger>
        <TooltipContent>17 Dec, 15:12 UTC</TooltipContent>
      </Tooltip>
      <Select items={NAMES.map((name) => ({ label: name, value: name }))} placeholder="Repository">
        <SelectTrigger aria-label="Repository" className="max-w-48">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {NAMES.map((name) => (
            <SelectItem key={name} value={name}>
              {name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Button onClick={() => toast.success("Limits saved", { description: "They apply from the next run on." })}>Say it worked</Button>
      <Button onClick={() => toast.error("The controller did not answer", { action: { label: "Try again" } })}>Say it failed</Button>
      <Command className="rounded-lg shadow-overlay">
        <CommandInput aria-label="Jump to" placeholder="Jump to" />
        <CommandList aria-label="Places">
          <CommandEmpty>Nothing matches.</CommandEmpty>
          <CommandGroup heading="Go to">
            {["Overview", "Runs", "Queue"].map((name) => (
              <CommandItem key={name} value={name}>
                {name}
              </CommandItem>
            ))}
          </CommandGroup>
        </CommandList>
      </Command>
      <Toaster />
    </>
  );
}
