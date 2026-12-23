/** Queue acceptance and missing per-device results are never completion evidence. */
export function firmwareDeviceOutcome(job: Record<string, unknown> | undefined, deviceId: string) {
  const results = Array.isArray(job?.devices) ? job.devices as Record<string, unknown>[] : [];
  const result = results.find(item => item.device_id === deviceId);
  const status = result?.status;
  const message = String(result?.message ?? job?.error_message ?? '');
  if (status === 'completed') return { status: 'success' as const, message };
  if (status === 'failed' || status === 'cancelled' || job?.status === 'failed' || job?.status === 'cancelled') {
    return { status: 'failed' as const, message };
  }
  if (status === 'running') return { status: 'running' as const, message };
  return { status: 'pending' as const, message };
}

/**
 * Where the unfinished devices of a job stand. The totals only say how many are not done; the device rows say which
 * of them run and which wait. Without rows they go by the job itself, and a job that ended leaves them not run.
 */
export function firmwareRollout(job: {
  status: string; total_devices: number; successful: number; failed: number; skipped?: number | null;
  devices?: unknown;
}) {
  const rest = Math.max(0, job.total_devices - job.successful - job.failed - (job.skipped ?? 0));
  const waiting = job.status === 'pending' || job.status === 'scheduled';
  let running = job.status === 'running' ? rest : 0;
  let pending = waiting ? rest : 0;
  if (Array.isArray(job.devices) && (waiting || job.status === 'running')) {
    const count = (...states: string[]) =>
      (job.devices as Record<string, unknown>[]).filter((row) => states.includes(String(row.status))).length;
    running = count('running', 'upgrading');
    pending = count('pending', 'scheduled');
  }
  return { running, pending, notRun: Math.max(0, rest - running - pending) };
}
