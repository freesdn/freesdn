// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from "react"

import { cn } from "@/lib/utils"
import { useHorizontalOverflow } from "@/hooks/useHorizontalOverflow"

/**
 * The horizontal scroller around a table. It marks itself `data-x-overflow="true"` while the table is wider than it,
 * and then the row actions column stays pinned to the right edge instead of sitting off screen (index.css).
 */
function TableScroller({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  const ref = React.useRef<HTMLDivElement>(null)
  const overflowing = useHorizontalOverflow(ref)
  // The pinned last column covers what lies under it, and the browser counts that as seen: it scrolls only to what it
  // cannot show. Keyboard focus under the column is moved clear of it. A mouse press moves nothing, or its click would
  // miss.
  React.useEffect(() => {
    const el = ref.current
    if (!el || !overflowing) return
    const moveClear = ({ target }: FocusEvent) => {
      if (!(target instanceof HTMLElement) || !target.matches(":focus-visible")) return
      const pinned = target.closest("tr")?.lastElementChild
      if (!pinned || pinned.contains(target) || target.contains(pinned) || getComputedStyle(pinned).position !== "sticky") return
      const box = target.getBoundingClientRect()
      const under = box.right - pinned.getBoundingClientRect().left
      // Never so far that its beginning leaves on the left.
      if (under > 0) el.scrollLeft += Math.min(under + 8, Math.max(0, box.left - el.getBoundingClientRect().left))
    }
    el.addEventListener("focusin", moveClear)
    return () => el.removeEventListener("focusin", moveClear)
  }, [overflowing])
  return <div ref={ref} data-x-overflow={overflowing || undefined} className={cn("relative w-full overflow-x-auto", className)} {...props} />
}

const Table = React.forwardRef<
  HTMLTableElement,
  React.HTMLAttributes<HTMLTableElement>
>(({ className, ...props }, ref) => (
  <TableScroller className="overflow-auto">
    <table
      ref={ref}
      // tabular-nums: equal-width digits so counts, ports, IPs and rates
      // line up down a column.
      // ui-table: when it scrolls sideways its row actions column stays on screen (index.css).
      className={cn("ui-table w-full caption-bottom text-sm tabular-nums", className)}
      {...props}
    />
  </TableScroller>
))
Table.displayName = "Table"

const TableHeader = React.forwardRef<
  HTMLTableSectionElement,
  React.HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <thead ref={ref} className={cn("[&_tr]:border-b", className)} {...props} />
))
TableHeader.displayName = "TableHeader"

const TableBody = React.forwardRef<
  HTMLTableSectionElement,
  React.HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <tbody
    ref={ref}
    className={cn("[&_tr:last-child]:border-0", className)}
    {...props}
  />
))
TableBody.displayName = "TableBody"

const TableFooter = React.forwardRef<
  HTMLTableSectionElement,
  React.HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <tfoot
    ref={ref}
    className={cn(
      "border-t bg-muted/50 font-medium [&>tr]:last:border-b-0",
      className
    )}
    {...props}
  />
))
TableFooter.displayName = "TableFooter"

const TableRow = React.forwardRef<
  HTMLTableRowElement,
  React.HTMLAttributes<HTMLTableRowElement>
>(({ className, ...props }, ref) => (
  <tr
    ref={ref}
    className={cn(
      "border-b border-border/50 transition-colors hover:bg-muted/40 data-[state=selected]:bg-muted",
      className
    )}
    {...props}
  />
))
TableRow.displayName = "TableRow"

const TableHead = React.forwardRef<
  HTMLTableCellElement,
  React.ThHTMLAttributes<HTMLTableCellElement>
>(({ className, ...props }, ref) => (
  <th
    ref={ref}
    className={cn(
      "h-11 px-4 text-left align-middle font-medium text-muted-foreground whitespace-nowrap [&:has([role=checkbox])]:pr-0",
      className
    )}
    {...props}
  />
))
TableHead.displayName = "TableHead"

const TableCell = React.forwardRef<
  HTMLTableCellElement,
  React.TdHTMLAttributes<HTMLTableCellElement>
>(({ className, ...props }, ref) => (
  <td
    ref={ref}
    // Same density as DataTable rows (px-4 py-3); p-4 made the shared
    // Table, used by the switch and access-point detail tables, visibly
    // taller per row than every DataTable beside it.
    className={cn("px-4 py-3 align-middle [&:has([role=checkbox])]:pr-0", className)}
    {...props}
  />
))
TableCell.displayName = "TableCell"

const TableCaption = React.forwardRef<
  HTMLTableCaptionElement,
  React.HTMLAttributes<HTMLTableCaptionElement>
>(({ className, ...props }, ref) => (
  <caption
    ref={ref}
    className={cn("mt-4 text-sm text-muted-foreground", className)}
    {...props}
  />
))
TableCaption.displayName = "TableCaption"

export {
  Table,
  TableHeader,
  TableBody,
  TableFooter,
  TableHead,
  TableRow,
  TableCell,
  TableCaption,
  TableScroller,
}
