// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Shared Types
 */
import type { QueryClient } from '@tanstack/react-query';
import type { HypervisorNode, HypervisorVM } from '@/lib/api';

export interface HypervisorTabProps {
  controllerId: string;
  nodes: HypervisorNode[];
  queryClient: QueryClient;
}

export interface VMTableProps extends HypervisorTabProps {
  items: HypervisorVM[];
  loading: boolean;
  error: boolean;
  refetch: () => void;
  label: string;
  onVmAction: (params: { node: string; vmType: string; vmid: number; action: string }) => void;
  onDelete: (params: { node: string; vmType: string; vmid: number }) => void;
  onClone: (vm: HypervisorVM) => void;
  onMigrate: (vm: HypervisorVM) => void;
  onResize: (vm: HypervisorVM) => void;
  onBackup: (vm: HypervisorVM) => void;
  onSnapshot: (vm: HypervisorVM) => void;
  onSnapList: (vm: HypervisorVM) => void;
  onConsole: (vm: HypervisorVM) => void;
  onEditConfig: (vm: HypervisorVM) => void;
  /** Bulk selection state */
  selectedVMs: Set<string>;
  onToggleSelect: (key: string) => void;
  onToggleSelectAll: () => void;
}

/** Unique key for a VM in bulk selection */
export function vmKey(vm: { node: string; vm_type: string; vmid: number }): string {
  return `${vm.node}:${vm.vm_type}:${vm.vmid}`;
}

/**
 * The selected guests that are still listed, as bulk targets. The selection keeps keys (node, type, id); until
 * 2026-12-08 a guest deleted from its row menu, or moved to another node by HA or a migration, stayed selected: the
 * bulk bar counted it and a bulk action was sent to a guest or a node that no longer held it.
 */
export function listedBulkTargets(
  selected: Set<string>,
  guests: ReadonlyArray<{ node: string; vm_type: string; vmid: number; name?: string | null }>,
): Array<BulkTarget & { name?: string }> {
  const byKey = new Map(guests.map((g) => [vmKey(g), g]));
  return Array.from(selected).flatMap((key) => {
    const guest = byKey.get(key);
    return guest ? [{ node: guest.node, vm_type: guest.vm_type, vmid: guest.vmid, name: guest.name ?? undefined }] : [];
  });
}

export interface BulkTarget {
  node: string;
  vm_type: string;
  vmid: number;
}
