// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN Design System - Unified Data Table Component
 * 
 * Enterprise-grade data table with consistent styling across all pages.
 * Features:
 * - Row selection with checkbox (select current page or all pages)
 * - Sorting by columns
 * - Pagination with 25 items default
 * - Global search/filtering
 * - Bulk action support
 * - Loading states
 * - Empty states
 */

import React, { useState, useMemo, ReactNode, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { useIsPhone } from '@/hooks/useIsPhone';
import { textMatches } from '@/lib/search';
import { compareCells } from '@/lib/compareCells';
import {
  useTable,
  tableFeatures,
  columnFilteringFeature,
  globalFilteringFeature,
  columnVisibilityFeature,
  rowPaginationFeature,
  rowSelectionFeature,
  rowSortingFeature,
  createFilteredRowModel,
  createPaginatedRowModel,
  createSortedRowModel,
  filterFns,
  sortFns,
  flexRender,
  ColumnDef,
  SortingState,
  ColumnFiltersState,
  RowSelectionState,
  type PaginationState,
  Column,
  Row,
  type RowData,
  type ReactTable,
} from '@tanstack/react-table';
import {
  ChevronUp,
  ChevronDown,
  ChevronsUpDown,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  Columns3,
  Search,
} from 'lucide-react';
import { Card, CardContent } from './card';
import { Button } from './button';
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from './dropdown-menu';
import { EmptyState, ErrorState, InlineErrorBanner } from './empty-state';
import { getApiErrorMessage } from '@/lib/api/errors';
import { Skeleton } from './skeleton';
import { SearchBar } from './search-bar';
import { cn } from '../../lib/utils';
import { TableScroller } from './table';
import { readTableMemory, tableMemoryKey, writeTableMemory } from '@/lib/tableMemory';
import { isNewTabClick } from '@/lib/pressable';

// TanStack v9 registers features explicitly. Keep the feature graph stable so
// sorting, filtering, selection, and pagination share one reactive table store.
const dataTableFeatures = tableFeatures({
  columnFilteringFeature,
  globalFilteringFeature,
  columnVisibilityFeature,
  rowPaginationFeature,
  rowSelectionFeature,
  rowSortingFeature,
  filteredRowModel: createFilteredRowModel(),
  paginatedRowModel: createPaginatedRowModel(),
  sortedRowModel: createSortedRowModel(),
  filterFns,
  sortFns,
});
type DataTableFeatures = typeof dataTableFeatures;

/**
 * The table search: TanStack's case-blind "includes", plus a MAC typed with other separators than the stored ones
 * (or none) still finds its row (`lib/search.ts`).
 */
const tableSearch = Object.assign(
  (row: Row<DataTableFeatures, Record<string, unknown>>, columnId: string, filterValue: unknown) =>
    textMatches(row.getValue(columnId), String(filterValue ?? '')),
  { autoRemove: (value: unknown) => !value },
);

// ============================================================================
// Types
// ============================================================================

export interface DataTableColumn<T> {
  id: string;
  header: string | ReactNode;
  accessorKey?: keyof T;
  accessorFn?: (row: T) => unknown;
  cell?: (row: T) => ReactNode;
  /**
   * Set false to turn sorting off. A column can only sort when it has an
   * `accessorKey` or `accessorFn` (the value to compare); without one it
   * renders a plain header whatever this says.
   */
  sortable?: boolean;
  /** Applied to every body cell of the column. */
  className?: string;
  /** Applied to the header cell. */
  headerClassName?: string;
  /**
   * With `enableColumnVisibility`, whether the user may hide this column.
   * Defaults to true for data columns; the selection column is never hideable.
   */
  hideable?: boolean;
  /** With `enableColumnVisibility`, start hidden until the user shows it. */
  defaultHidden?: boolean;
  /** Plain-text name for the column picker, and for a screen reader, when `header` is empty or not a string. */
  menuLabel?: string;
  /**
   * On a phone this column stands in front of the ones without it (several keep their order). For lists whose name
   * comes after other columns: two badges in front of it filled the screen, and no row said what it was about.
   */
  phoneLead?: boolean;
  /**
   * Horizontal alignment of the header and every cell. Right-align numeric
   * columns (counts, ports, throughput, uptime) so digits line up; the table
   * already renders figures at fixed width.
   */
  align?: 'left' | 'center' | 'right';
}

export interface SelectionInfo<T> {
  selectedRows: T[];
  selectedCount: number;
  totalCount: number;
  isAllPageSelected: boolean;
  isAllSelected: boolean;
  selectAll: () => void;
  clearSelection: () => void;
}

export interface DataTableProps<T> {
  /** Data array to display */
  data: T[];
  /** Column definitions */
  columns: DataTableColumn<T>[];
  /** Loading state */
  isLoading?: boolean;
  /** Enable row selection */
  selectable?: boolean;
  /** Callback when selection changes - includes full selection info for BulkActionsBar */
  onSelectionChange?: (selectedRows: T[], selectionInfo?: SelectionInfo<T>) => void;
  /** Search placeholder text */
  searchPlaceholder?: string;
  /** Enable search/filtering */
  searchable?: boolean;
  /** Custom empty state component */
  emptyState?: ReactNode;
  /**
   * The text of a search the page applied itself before passing `data` (its own SearchBar). When it is set and
   * nothing is left, the table says "No X match ..." instead of the first-use empty state, which reads as if
   * there were no data at all.
   */
  searchQuery?: string;
  /** Custom loading skeleton rows count */
  skeletonRows?: number;
  /** Row key accessor */
  getRowId?: (row: T) => string;
  /**
   * The row's name for its selection checkbox ("Select core-sw-1"). Without
   * it every checkbox is announced as just "Select row".
   */
  getRowLabel?: (row: T) => string;
  /** Row click handler */
  onRowClick?: (row: T) => void;
  /**
   * The address a row opens, when it opens a page. A row is not a link, so Ctrl/Cmd-click, Shift-click and a
   * middle click used to open the page in place (or do nothing); with this they open it in a new tab, as a link
   * would. A plain click still runs `onRowClick`.
   */
  rowHref?: (row: T) => string;
  /** Custom class for the table container */
  className?: string;
  /** Enable pagination */
  paginated?: boolean;
  /** Page size options */
  pageSizeOptions?: number[];
  /** Default page size */
  defaultPageSize?: number;
  /** Item name for display (e.g., "devices", "users") */
  itemName?: string;
  /** Total count for server-side pagination */
  totalCount?: number;
  /** Which part of a longer list `data` is. Another part starts at the first page of the table. */
  partKey?: string | number;
  /**
   * Embedded mode · removes the internal Card wrapper so the table renders
   * directly inside an outer Card without double-nesting.  Search bar gets
   * horizontal padding to align with CardHeader.
   */
  embedded?: boolean;
  /**
   * The parent's copy of the selection, for pages that clear or prune it
   * themselves (a BulkActionsBar "clear", a finished bulk action). Without
   * this, clearing the parent's array hid the bar but left every checkbox
   * ticked, and the next tick re-announced the stale rows.
   */
  selectedRows?: T[];
  /**
   * Show a column picker in the header row. Persisted per browser under
   * `columnVisibilityKey` when one is given.
   */
  enableColumnVisibility?: boolean;
  /** localStorage key for the column picker's choice (e.g. 'devices'). */
  columnVisibilityKey?: string;
  /**
   * Row density. `compact` suits long inventories (switch ports, access
   * points, clients) where operators scan many rows at once.
   */
  density?: 'comfortable' | 'compact';
  /**
   * The query error, if loading failed. With no rows it replaces the table
   * with an error state carrying the server's message; with rows (stale data
   * from a failed refetch) it shows a banner above them instead.
   */
  error?: unknown;
  /** Retry handler for the error state (usually the query's refetch). */
  onRetry?: () => void;
}

// ============================================================================
// Styled Checkbox Component (slick dark style, easier to see when checked)
// ============================================================================

/** The key a column's renderers live under: its id, else its accessorKey, else its position. */
function rendererKey(col: { id?: string; accessorKey?: unknown }, index: number): string {
  return col.id ?? (col.accessorKey != null ? `key:${String(col.accessorKey)}` : `at:${index}`);
}

/** A column's header and cell renderers, kept for the life of the table (see `renderersFor`). */
interface StableRenderers<T extends RowData> {
  header: (ctx: { column: Column<DataTableFeatures, T, unknown> }) => ReactNode;
  cell: (ctx: { row: Row<DataTableFeatures, T> }) => ReactNode;
}

interface TableCheckboxProps {
  checked: boolean | 'indeterminate';
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  'aria-label'?: string;
}

function TableCheckbox({ checked, onChange, disabled, 'aria-label': ariaLabel }: TableCheckboxProps) {
  // The 16px box sits in a 24px label (negative margin keeps the layout): WCAG 2.2 target size on phones,
  // where the box was crowded against the row's first link. Clicking the padding toggles the box.
  return (
    <label className="-m-1 inline-flex cursor-pointer p-1" onClick={(e) => e.stopPropagation()}>
    <input
      type="checkbox"
      checked={checked === true}
      ref={(el) => {
        if (el) el.indeterminate = checked === 'indeterminate';
      }}
      onChange={(e) => {
        e.stopPropagation();
        if (!disabled) onChange(e.target.checked);
      }}
      onClick={(e) => e.stopPropagation()}
      disabled={disabled}
      aria-label={ariaLabel}
      className={cn(
        'h-4 w-4 rounded border-border bg-transparent cursor-pointer accent-primary',
        // A 20%-opacity ring on :focus was close to invisible and also showed
        // on mouse clicks; use the standard keyboard ring.
        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background',
        disabled && 'opacity-50 cursor-not-allowed'
      )}
    />
    </label>
  );
}

// ============================================================================
// Sort Button Component
// ============================================================================

interface SortButtonProps<T extends RowData> {
  column: Column<DataTableFeatures, T, unknown>;
  children: ReactNode;
  align?: 'left' | 'center' | 'right';
}

function SortButton<T extends RowData>({ column, children, align = 'left' }: SortButtonProps<T>) {
  const sorted = column.getIsSorted();
  
  return (
    <Button
      variant="ghost"
      size="sm"
      className={cn(
        'h-8 font-medium text-muted-foreground hover:text-foreground',
        // Pull the button's padding out so its label lines up with the cells.
        align === 'right' ? '-mr-3' : align === 'center' ? '' : '-ml-3',
      )}
      onClick={() => column.toggleSorting(sorted === 'asc')}
    >
      {children}
      {sorted === 'asc' ? (
        <ChevronUp className="ml-1 h-4 w-4" />
      ) : sorted === 'desc' ? (
        <ChevronDown className="ml-1 h-4 w-4" />
      ) : (
        <ChevronsUpDown className="ml-1 h-4 w-4 opacity-40" />
      )}
    </Button>
  );
}

// ============================================================================
// Loading Skeleton Component
// ============================================================================

function TableSkeleton({
  rows = 10,
  columns = 6,
  embedded = false,
  label,
}: {
  rows?: number;
  columns?: number;
  /** Inside an outer Card already: render without a Card of its own. */
  embedded?: boolean;
  /** Announced to screen readers while loading. */
  label?: string;
}) {
  // One placeholder per column (capped), so the skeleton has the table's shape.
  const cells = Math.min(Math.max(columns, 2), 8);
  const body = (
    <div className="space-y-0" role="status" aria-busy="true" aria-live="polite">
      {label && <span className="sr-only">{label}</span>}
      {/* Header skeleton */}
      <div className="flex items-center gap-4 h-12 px-4 border-b border-border/50 bg-muted/30">
        {Array.from({ length: cells }).map((_, i) => (
          <Skeleton key={i} className={cn('h-4 flex-1', i === 0 ? 'max-w-[140px]' : 'max-w-[100px]')} />
        ))}
      </div>
      {/* Row skeletons */}
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="flex items-center gap-4 px-4 py-3 border-b border-border/30 last:border-0">
          {Array.from({ length: cells }).map((__, j) => (
            <Skeleton
              key={j}
              className={cn('h-4 flex-1', j === 0 ? 'max-w-[180px]' : 'max-w-[110px]')}
            />
          ))}
        </div>
      ))}
    </div>
  );
  if (embedded) return body;
  return (
    <Card>
      <CardContent className="p-0">{body}</CardContent>
    </Card>
  );
}

// ============================================================================
// Default Empty State Component
// ============================================================================

function DefaultEmptyState({ searchQuery, itemName }: { searchQuery?: string; itemName: string }) {
  const { t } = useTranslation('common');
  return (
    <EmptyState
      icon={Search}
      title={t('DataTable.empty.title', { itemName })}
      description={
        searchQuery
          ? t('DataTable.empty.searchDescription', { itemName, searchQuery })
          : t('DataTable.empty.description', { itemName })
      }
    />
  );
}

// ============================================================================
// Pagination Component
// ============================================================================

interface PaginationProps<T extends RowData> {
  table: ReactTable<DataTableFeatures, T>;
  pageSizeOptions: number[];
  itemName: string;
  totalCount?: number;
}

function Pagination<T extends RowData>({ table, pageSizeOptions, itemName, totalCount }: PaginationProps<T>) {
  const { t } = useTranslation('common');
  const { pageIndex, pageSize } = table.state.pagination;
  const pagesRef = React.useRef<HTMLDivElement>(null);
  // The first or last page switches the pressed button off, and the browser takes the keyboard focus from it: the
  // focus goes to the button next to it, which turns the page back.
  React.useLayoutEffect(() => {
    const pressed = document.activeElement;
    const buttons = [...(pagesRef.current?.querySelectorAll('button') ?? [])];
    if (!(pressed instanceof HTMLButtonElement) || !pressed.disabled || !buttons.includes(pressed)) return;
    const on = buttons.filter((button) => !button.disabled);
    (buttons.indexOf(pressed) < buttons.length / 2 ? on[0] : on[on.length - 1])?.focus();
  }, [pageIndex]);
  const totalItems = totalCount ?? table.getFilteredRowModel().rows.length;
  const startItem = totalItems > 0 ? pageIndex * pageSize + 1 : 0;
  const endItem = Math.min((pageIndex + 1) * pageSize, totalItems);
  const pageCount = table.getPageCount() || 1;
  
  return (
    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 px-3 sm:px-4 py-3 border-t border-border/50">
      {/* Left side - showing count */}
      <p className="text-xs sm:text-sm text-muted-foreground">
        {t('DataTable.pagination.showing', { startItem, endItem, count: totalItems, itemName })}
      </p>

      {/* Right side - page navigation */}
      <div className="flex items-center justify-between sm:justify-end gap-2 sm:gap-4 flex-wrap">
        {/* Page size selector */}
        <div className="flex items-center gap-2">
          <select
            value={pageSize}
            onChange={(e) => table.setPageSize(Number(e.target.value))}
            aria-label={t('DataTable.pagination.rowsPerPage')}
            className="h-8 rounded-md border border-input bg-background px-2 text-sm text-foreground tabular-nums focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {pageSizeOptions.map((size) => (
              <option key={size} value={size}>
                {size}
              </option>
            ))}
          </select>
        </div>
        
        {/* Page info and navigation */}
        <div className="flex items-center gap-2">
          <span className="text-sm text-muted-foreground whitespace-nowrap">
            {t('DataTable.pagination.pageOf', { current: pageIndex + 1, total: pageCount })}
          </span>
          <div ref={pagesRef} className="flex items-center gap-1">
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={() => table.setPageIndex(0)}
              disabled={!table.getCanPreviousPage()}
              aria-label={t('DataTable.pagination.firstPage')}
            >
              <ChevronsLeft className="h-4 w-4" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={() => table.previousPage()}
              disabled={!table.getCanPreviousPage()}
              aria-label={t('DataTable.pagination.previousPage')}
            >
              <ChevronLeft className="h-4 w-4" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={() => table.nextPage()}
              disabled={!table.getCanNextPage()}
              aria-label={t('DataTable.pagination.nextPage')}
            >
              <ChevronRight className="h-4 w-4" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={() => table.setPageIndex(table.getPageCount() - 1)}
              disabled={!table.getCanNextPage()}
              aria-label={t('DataTable.pagination.lastPage')}
            >
              <ChevronsRight className="h-4 w-4" />
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// Column visibility persistence
// ============================================================================

const VISIBILITY_PREFIX = 'freesdn-table-columns:';

function readStoredVisibility(key: string | undefined): Record<string, boolean> | null {
  if (!key) return null;
  try {
    const raw = window.localStorage.getItem(VISIBILITY_PREFIX + key);
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, boolean>) : null;
  } catch {
    return null;
  }
}

function writeStoredVisibility(key: string | undefined, value: Record<string, boolean>) {
  if (!key) return;
  try {
    window.localStorage.setItem(VISIBILITY_PREFIX + key, JSON.stringify(value));
  } catch {
    // Private mode or blocked storage: the choice simply does not persist.
  }
}

const ALIGN_CLASS = { left: 'text-left', center: 'text-center', right: 'text-right' } as const;

/**
 * A table wider than its scroller left each row's actions at the far right, off screen. The `actions` column carries
 * this marker; while the scroller overflows (TableScroller sets data-x-overflow) it stays pinned to the right edge
 * (index.css). A table that fits is unchanged.
 */
const STICKY_ACTIONS = 'ui-actions-col';

// Controls inside a clickable row act on their own: a click on one must not
// also open the row.
const ROW_CONTROL = 'button, a[href], input, select, textarea, label, [role="menuitem"], [role="menu"], [role="checkbox"], [role="switch"], [data-row-click-ignore]';

/**
 * Whether a click on a row should open it. React bubbles events from a
 * portal (an open dropdown menu, a dialog) through the component tree, so a
 * menu item chosen from a row's actions menu reached the row's onClick and
 * navigated away too; so did the menu's trigger button. Only a click on the
 * row's own content opens it.
 */
function isRowOpeningClick(event: React.MouseEvent<HTMLElement>): boolean {
  const target = event.target;
  if (!(target instanceof Element) || !event.currentTarget.contains(target)) return false;
  const control = target.closest(ROW_CONTROL);
  return !control || !event.currentTarget.contains(control);
}

function ariaSort(sorted: false | 'asc' | 'desc'): 'ascending' | 'descending' | 'none' {
  return sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : 'none';
}

// ============================================================================
// Main DataTable Component
// ============================================================================

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function DataTable<T extends Record<string, any>>({
  data,
  columns: columnDefs,
  isLoading = false,
  selectable = false,
  onSelectionChange,
  searchPlaceholder,
  searchable = true,
  emptyState,
  searchQuery: outerSearch,
  skeletonRows = 10,
  getRowId = (row) => row.id,
  getRowLabel,
  onRowClick,
  rowHref,
  className,
  paginated = true,
  pageSizeOptions = [10, 25, 50, 100],
  defaultPageSize = 25,
  itemName: itemNameProp,
  totalCount,
  partKey,
  embedded = false,
  selectedRows,
  enableColumnVisibility = false,
  columnVisibilityKey,
  density = 'comfortable',
  error,
  onRetry,
}: DataTableProps<T>) {
  const { t } = useTranslation('common');
  const isPhone = useIsPhone();
  const rowsId = React.useId();
  const resolvedSearchPlaceholder = searchPlaceholder ?? t('DataTable.searchPlaceholder');
  // The noun in "No items found" and "Showing 1 to 10 of 31 items": an English default read
  // "No se encontraron items" in Spanish.
  const resolvedItemName = itemNameProp ?? t('DataTable.items');
  // Sort and page are remembered for this place in the browser history, like the search text: Back from a row or a
  // reload returns to the same page of the same order (see lib/tableMemory).
  const [memoryKey] = useState(() => tableMemoryKey(columnDefs.map((c, i) => rendererKey(c, i))));
  const [remembered] = useState(() => readTableMemory(memoryKey));
  const [sorting, setSorting] = useState<SortingState>(remembered?.sorting ?? []);
  const [pagination, setPagination] = useState<PaginationState>({
    pageIndex: remembered?.pageIndex ?? 0,
    pageSize: remembered?.pageSize ?? defaultPageSize,
  });
  const [columnFilters, setColumnFilters] = useState<ColumnFiltersState>([]);
  const [rowSelection, setRowSelection] = useState<RowSelectionState>({});
  const [globalFilter, setGlobalFilter] = useState('');
  const defaultVisibility = useMemo(() => {
    const hidden: Record<string, boolean> = {};
    for (const col of columnDefs) if (col.defaultHidden) hidden[col.id] = false;
    return hidden;
  }, [columnDefs]);
  const [columnVisibility, setColumnVisibility] = useState<Record<string, boolean>>(() =>
    enableColumnVisibility
      ? { ...defaultVisibility, ...(readStoredVisibility(columnVisibilityKey) ?? {}) }
      : {},
  );
  const columnMeta = useMemo(() => new Map(columnDefs.map((c) => [c.id, c])), [columnDefs]);

  // Cell and header renderers keep one identity for the life of the table and read the latest column definitions
  // through `live`. flexRender renders a renderer function as a component, and pages pass a new `columns` array (and
  // often a new `getRowLabel`) on every render: each periodic refetch handed React new component types, so it
  // rebuilt every cell. An open row menu closed under the pointer, keyboard focus in a row fell to the page, and
  // every row's menu button came back as a new element.
  // Renderers are keyed by the column's id, else its accessorKey, else its position: many columns have no id.
  const columnsByKey = useMemo(() => new Map(columnDefs.map((c, i) => [rendererKey(c, i), c])), [columnDefs]);
  const live = React.useRef({ columnsByKey, getRowLabel, t });
  live.current = { columnsByKey, getRowLabel, t };
  const renderers = React.useRef(new Map<string, StableRenderers<T>>());
  const renderersFor = React.useCallback((id: string): StableRenderers<T> => {
    let found = renderers.current.get(id);
    if (!found) {
      found = {
        header: ({ column }) => {
          const col = live.current.columnsByKey.get(id);
          return column.getCanSort()
            ? <SortButton column={column} align={col?.align}>{col?.header}</SortButton>
            : <span className="font-medium text-muted-foreground text-xs">{col?.header}</span>;
        },
        cell: ({ row }) => live.current.columnsByKey.get(id)?.cell?.(row.original) ?? null,
      };
      renderers.current.set(id, found);
    }
    return found;
  }, []);
  const [selectionRenderers] = useState<Pick<ColumnDef<DataTableFeatures, T>, 'header' | 'cell'>>(() => ({
    header: ({ table }) => {
      const isAllPageSelected = table.getIsAllPageRowsSelected();
      const isSomeSelected = table.getIsSomePageRowsSelected();
      return (
        <TableCheckbox
          checked={isAllPageSelected ? true : isSomeSelected ? 'indeterminate' : false}
          onChange={(checked) => table.toggleAllPageRowsSelected(checked)}
          aria-label={live.current.t('DataTable.selectAllRows')}
        />
      );
    },
    cell: ({ row }) => {
      const { getRowLabel: label, t: tr } = live.current;
      const name = label?.(row.original);
      return (
        <TableCheckbox
          checked={row.getIsSelected()}
          onChange={(checked) => row.toggleSelected(checked)}
          aria-label={name ? tr('DataTable.selectRowNamed', { name }) : tr('DataTable.selectRow')}
        />
      );
    },
  }));

  // Convert our column definitions to TanStack Table format
  const columns = useMemo<ColumnDef<DataTableFeatures, T>[]>(() => {
    const cols: ColumnDef<DataTableFeatures, T>[] = [];

    // Add selection column if selectable
    if (selectable) {
      cols.push({
        id: 'select',
        ...selectionRenderers,
        enableSorting: false,
        enableHiding: false,
      });
    }

    // Add data columns · only include accessorKey/accessorFn/cell when defined
    // to avoid overriding TanStack Table defaults with undefined
    const placed = columnDefs.map((col, index) => ({ col, key: rendererKey(col, index) }));
    if (isPhone) placed.sort((a, b) => Number(!!b.col.phoneLead) - Number(!!a.col.phoneLead));
    placed.forEach(({ col, key }) => {
      // A column sorts only when it has a value to sort by. One with just a
      // `cell` renderer (actions, badges built from several fields) used to
      // get a sort button that did nothing when clicked; TanStack itself
      // reports such a column as unsortable, so ask it.
      const canSort = col.sortable !== false && (col.accessorKey != null || col.accessorFn != null);
      const colDef: ColumnDef<DataTableFeatures, T> = {
        id: col.id,
        header: renderersFor(key).header,
        enableSorting: canSort,
        // Empty values last in both directions, the rest compared naturally (lib/compareCells.ts).
        sortFn: (rowA, rowB, columnId) =>
          compareCells(
            rowA.getValue(columnId),
            rowB.getValue(columnId),
            rowA.table.getColumn(columnId)?.getIsSorted() === 'desc',
          ),
      };
      if (col.accessorKey != null) (colDef as ColumnDef<DataTableFeatures, T> & { accessorKey: string }).accessorKey = col.accessorKey as string;
      if (col.accessorFn) (colDef as ColumnDef<DataTableFeatures, T> & { accessorFn: (row: T) => unknown }).accessorFn = col.accessorFn;
      // A column with only a `cell` renderer gave the search box nothing to match, so on tables built from such
      // columns the search filtered nothing. When the column id names a field of the row, search that field (a
      // string or number; the column still does not sort, and its cell still renders).
      else if (col.accessorKey == null && col.id) {
        const key = col.id;
        (colDef as ColumnDef<DataTableFeatures, T> & { accessorFn: (row: T) => unknown }).accessorFn = (row: T) => {
          const v = (row as Record<string, unknown>)[key];
          return typeof v === 'string' || typeof v === 'number' ? v : undefined;
        };
      }
      if (col.cell) colDef.cell = renderersFor(key).cell;
      cols.push(colDef);
    });

    return cols;
  }, [columnDefs, selectable, renderersFor, selectionRenderers, isPhone]);

  const table = useTable({
    features: dataTableFeatures,
    data,
    columns,
    state: {
      sorting,
      columnFilters,
      rowSelection,
      // A pasted value often carries a space at either end; it would match nothing.
      globalFilter: globalFilter.trim(),
      columnVisibility,
      pagination,
    },
    onPaginationChange: setPagination,
    // TanStack moved back to page 1 whenever the rows changed, which includes every periodic refetch: a user on
    // page 2 of the clients list was thrown to page 1 every few seconds. The page now moves only when what is
    // listed changes (search, filters, sort, row count; see below).
    autoResetPageIndex: false,
    globalFilterFn: tableSearch as never,
    enableRowSelection: selectable,
    onSortingChange: setSorting,
    onColumnFiltersChange: setColumnFilters,
    onRowSelectionChange: setRowSelection,
    onGlobalFilterChange: setGlobalFilter,
    onColumnVisibilityChange: setColumnVisibility,
    manualPagination: !paginated,
    getRowId: (row) => getRowId(row),
  });

  // Back to page 1 when the list itself changes: a new search, filter, sort or part, or a different number of rows (a
  // page filter applied outside the table). Loading is not a change: rows that arrive from nothing, or in steps
  // while the page settles (some pages merge several queries), leave a remembered page where it is.
  const listShape = JSON.stringify([globalFilter.trim(), outerSearch?.trim() ?? '', columnFilters, sorting, partKey]);
  const lastShape = React.useRef(listShape);
  const lastCount = React.useRef(data.length);
  const settling = React.useRef(true);
  useEffect(() => {
    const id = window.setTimeout(() => (settling.current = false), 3000);
    return () => window.clearTimeout(id);
  }, []);
  useEffect(() => {
    const countChanged = !settling.current && lastCount.current !== 0 && lastCount.current !== data.length;
    if (listShape !== lastShape.current || countChanged) {
      setPagination((p) => (p.pageIndex === 0 ? p : { ...p, pageIndex: 0 }));
    }
    lastShape.current = listShape;
    lastCount.current = data.length;
  }, [listShape, data.length]);

  // Never past the last page (rows removed while on it).
  const pageCount = paginated ? table.getPageCount() : 1;
  useEffect(() => {
    if (pageCount > 0 && pagination.pageIndex >= pageCount) {
      setPagination((p) => ({ ...p, pageIndex: pageCount - 1 }));
    }
  }, [pageCount, pagination.pageIndex]);

  useEffect(() => {
    writeTableMemory(memoryKey, { sorting, pageIndex: pagination.pageIndex, pageSize: pagination.pageSize }, defaultPageSize);
  }, [memoryKey, sorting, pagination.pageIndex, pagination.pageSize, defaultPageSize]);

  // Notify parent of selection changes - use useRef to avoid infinite loop
  const prevSelectionRef = React.useRef<string>('');
  // What the parent acts on is the selected rows the search and filters leave showing. Until 2026-12-08 this was
  // reported only when the selection itself changed: select two rows, search so one is left, and a bulk action still
  // took both, the hidden one included. The key now follows the shown selection and the shown row count.
  const shownSelectionKey = onSelectionChange
    ? `${table.getFilteredSelectedRowModel().rows.map((row) => row.id).join(',')}|${table.getFilteredRowModel().rows.length}`
    : '';

  useEffect(() => {
    if (onSelectionChange) {
      const selectionKey = shownSelectionKey;
      if (selectionKey !== prevSelectionRef.current) {
        prevSelectionRef.current = selectionKey;
        const selectedRows = table.getFilteredSelectedRowModel().rows.map(row => row.original);
        const allRowsCount = table.getFilteredRowModel().rows.length;
        const selectedCount = selectedRows.length;
        const isAllPageSelected = table.getIsAllPageRowsSelected();
        const isAllSelected = selectedCount === allRowsCount && allRowsCount > 0;
        
        const selectionInfo: SelectionInfo<T> = {
          selectedRows,
          selectedCount,
          totalCount: allRowsCount,
          isAllPageSelected,
          isAllSelected,
          selectAll: () => table.toggleAllRowsSelected(true),
          clearSelection: () => table.resetRowSelection(),
        };
        
        onSelectionChange(selectedRows, selectionInfo);
      }
    }
  }, [shownSelectionKey, onSelectionChange, table]);

  // Follow the parent's selection when it is passed in (see `selectedRows`).
  const selectedRowKey = selectedRows?.map((row) => getRowId(row)).sort().join(',');
  useEffect(() => {
    if (selectedRowKey === undefined) return;
    const current = Object.keys(rowSelection).filter((k) => rowSelection[k]).sort().join(',');
    if (selectedRowKey === current) return;
    // Pre-seed the change-notification key so this sync is not echoed back.
    prevSelectionRef.current = selectedRowKey;
    setRowSelection(
      Object.fromEntries(selectedRowKey ? selectedRowKey.split(',').map((id) => [id, true]) : []),
    );
    // Only the parent's selection drives this; rowSelection is read, not watched.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedRowKey]);

  useEffect(() => {
    if (enableColumnVisibility) writeStoredVisibility(columnVisibilityKey, columnVisibility);
  }, [enableColumnVisibility, columnVisibilityKey, columnVisibility]);

  const hideableColumns = enableColumnVisibility
    ? table.getAllLeafColumns().filter((col) => {
        const meta = columnMeta.get(col.id);
        if (!meta || meta.hideable === false) return false;
        return typeof meta.header === 'string' ? meta.header.trim() !== '' : !!meta.menuLabel;
      })
    : [];
  const visibleDataColumns = table.getVisibleLeafColumns().filter((c) => c.id !== 'select').length;

  const columnMenu = hideableColumns.length > 0 && (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="icon"
          className="h-8 w-8 text-muted-foreground hover:text-foreground"
          aria-label={t('DataTable.columns.button')}
          title={t('DataTable.columns.button')}
        >
          <Columns3 className="h-4 w-4" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-56">
        <DropdownMenuLabel>{t('DataTable.columns.title')}</DropdownMenuLabel>
        <DropdownMenuSeparator />
        {hideableColumns.map((col) => {
          const meta = columnMeta.get(col.id);
          const label = typeof meta?.header === 'string' ? meta.header : (meta?.menuLabel ?? col.id);
          const visible = col.getIsVisible();
          return (
            <DropdownMenuCheckboxItem
              key={col.id}
              checked={visible}
              // Never let the last data column go: an empty table reads as no data.
              disabled={visible && visibleDataColumns <= 1}
              onCheckedChange={(checked) => col.toggleVisibility(!!checked)}
              onSelect={(e) => e.preventDefault()}
            >
              {label}
            </DropdownMenuCheckboxItem>
          );
        })}
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => setColumnVisibility(defaultVisibility)}>
          {t('DataTable.columns.reset')}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
  const visibleLeaves = table.getVisibleLeafColumns();
  const lastColumnId = visibleLeaves[visibleLeaves.length - 1]?.id;
  const menuInActionsHeader = !!columnMenu && lastColumnId === 'actions';
  const extraMenuColumn = !!columnMenu && !menuInActionsHeader;

  // Show loading skeleton
  if (isLoading) {
    // Embedded tables already sit in the page's Card: a second Card here
    // drew a box inside the box until the data arrived.
    return (
      <TableSkeleton
        rows={skeletonRows}
        columns={columns.length}
        embedded={embedded}
        label={t('DataTable.loading', { itemName: resolvedItemName })}
      />
    );
  }

  const errorMessage = error ? getApiErrorMessage(error) : null;
  const alignClass = (columnId: string) => {
    const align = columnMeta.get(columnId)?.align;
    return align ? ALIGN_CLASS[align] : undefined;
  };

  // Shared table + pagination markup
  const tableContent = (
    <>
      {errorMessage && data.length > 0 && (
        <InlineErrorBanner onRetry={onRetry} className="m-3">
          {errorMessage}
        </InlineErrorBanner>
      )}
      {errorMessage && data.length === 0 ? (
        <ErrorState message={errorMessage} onRetry={onRetry} />
      ) : data.length === 0 && !globalFilter.trim() && !outerSearch?.trim() ? (
        emptyState || <DefaultEmptyState itemName={resolvedItemName} />
      ) : table.getRowModel().rows.length === 0 ? (
        <DefaultEmptyState searchQuery={globalFilter.trim() || outerSearch?.trim()} itemName={resolvedItemName} />
      ) : (
        <>
          {/* relative: an absolutely positioned child (a screen-reader-only
              header label) is placed inside the scroller instead of at the
              far right of the page, where it widened the whole document. */}
          <TableScroller className="overflow-x-auto" data-testid="data-table-scroller">
            {/* tabular-nums: digits take equal width, so counts, IPs, MACs and
                rates line up down a column instead of jittering. */}
            <table className="w-full tabular-nums" aria-label={t('DataTable.tableAriaLabel', { itemName: resolvedItemName })}>
              <thead>
                <tr className="border-b border-border/50">
                  {table.getHeaderGroups().map((headerGroup) =>
                    headerGroup.headers.map((header) => (
                      <th
                        key={header.id}
                        scope="col"
                        aria-label={
                          columnMeta.get(header.id)?.header === ''
                            ? columnMeta.get(header.id)?.menuLabel ?? (header.id === 'actions' ? t('actions') : undefined)
                            : undefined
                        }
                        aria-sort={
                          header.column.getCanSort() ? ariaSort(header.column.getIsSorted()) : undefined
                        }
                        className={cn(
                          'text-left align-middle text-sm font-medium text-muted-foreground whitespace-nowrap',
                          density === 'compact' ? 'px-3' : 'px-4',
                          density === 'compact' ? 'h-10' : 'h-12',
                          header.id === 'select' && 'w-12',
                          header.id === 'actions' && cn('text-right', STICKY_ACTIONS),
                          alignClass(header.id),
                          columnMeta.get(header.id)?.headerClassName
                        )}
                      >
                        {header.isPlaceholder ? null : (
                          <>
                            {flexRender(header.column.columnDef.header, header.getContext())}
                            {menuInActionsHeader && header.id === 'actions' && columnMenu}
                          </>
                        )}
                      </th>
                    ))
                  )}
                  {extraMenuColumn && (
                    <th scope="col" className="h-12 w-10 px-2 text-right align-middle">
                      {columnMenu}
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {table.getRowModel().rows.map((row) => {
                  // The browser gives a table row no name of its own, and a row that opens is a stop of the Tab key.
                  const rowName = onRowClick && getRowLabel?.(row.original);
                  const ownContent = onRowClick && !rowName ? `${rowsId}-${row.index}` : undefined;
                  return (
                  <tr
                    key={row.id}
                    id={ownContent}
                    aria-label={rowName || undefined}
                    aria-labelledby={ownContent}
                    onClick={(e) => {
                      if (!onRowClick || !isRowOpeningClick(e)) return;
                      if (rowHref && isNewTabClick(e)) {
                        window.open(rowHref(row.original), '_blank', 'noopener');
                        return;
                      }
                      onRowClick(row.original);
                    }}
                    onAuxClick={
                      rowHref
                        ? (e) => {
                            if (e.button === 1 && isRowOpeningClick(e)) {
                              e.preventDefault();
                              window.open(rowHref(row.original), '_blank', 'noopener');
                            }
                          }
                        : undefined
                    }
                    // Clickable rows open from the keyboard too, not only
                    // with a mouse.
                    tabIndex={onRowClick ? 0 : undefined}
                    onKeyDown={
                      onRowClick
                        ? (e) => {
                            if (e.target !== e.currentTarget) return;
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              onRowClick(row.original);
                            }
                          }
                        : undefined
                    }
                    className={cn(
                      'border-b border-border/30 last:border-0 transition-colors',
                      'hover:bg-muted/30',
                      row.getIsSelected() && 'bg-primary/5',
                      onRowClick &&
                        'cursor-pointer focus-visible:outline-none focus-visible:bg-muted/40 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring'
                    )}
                  >
                    {row.getVisibleCells().map((cell) => (
                      <td
                        key={cell.id}
                        className={cn(
                          'align-middle',
                          density === 'compact' ? 'px-3' : 'px-4',
                          // Compact rows also use the small text size, so a
                          // long inventory fits more columns before it scrolls.
                          density === 'compact' ? 'py-2 text-sm' : 'py-3',
                          cell.column.id === 'actions' && cn('text-right', STICKY_ACTIONS),
                          alignClass(cell.column.id),
                          columnMeta.get(cell.column.id)?.className
                        )}
                      >
                        {flexRender(
                          cell.column.columnDef.cell,
                          cell.getContext()
                        )}
                      </td>
                    ))}
                    {extraMenuColumn && <td className="w-10" />}
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </TableScroller>

          {/* Pagination */}
          {paginated && (
            <Pagination 
              table={table} 
              // A list that starts with 15 rows offers 15: the box showed its first choice (10) instead.
              pageSizeOptions={[...new Set([...pageSizeOptions, defaultPageSize])].sort((a, b) => a - b)}
              itemName={resolvedItemName}
              totalCount={totalCount}
            />
          )}
        </>
      )}
    </>
  );

  // Embedded mode: no Card wrapper · renders directly inside an outer Card
  if (embedded) {
    return (
      <div className={cn(className)}>
        {searchable && (
          <div className="px-6 pb-4">
            <SearchBar
              value={globalFilter}
              onChange={setGlobalFilter}
              resultCount={table.getFilteredRowModel().rows.length}
              placeholder={resolvedSearchPlaceholder}
            />
          </div>
        )}
        {tableContent}
      </div>
    );
  }

  // Default mode: wraps table in its own Card
  return (
    <div className={cn('space-y-4', className)}>
      {/* Search Bar */}
      {searchable && (
        <SearchBar
          value={globalFilter}
          onChange={setGlobalFilter}
          resultCount={table.getFilteredRowModel().rows.length}
          placeholder={resolvedSearchPlaceholder}
        />
      )}

      {/* Table */}
      <Card>
        <CardContent className="p-0">
          {tableContent}
        </CardContent>
      </Card>
    </div>
  );
}

// ============================================================================
// Exports
// ============================================================================

export { TableSkeleton, DefaultEmptyState, TableCheckbox };
