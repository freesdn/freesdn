// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN, Holiday Schedule Panel
 *
 * Two-section panel:
 * 1. Holiday entries (NVR-level or camera-level), list of named date ranges
 * 2. Holiday recording schedule, per-camera schedule for holiday days
 */

import { useState, useEffect, useMemo, useRef } from "react";
import { useTimeoutSlot } from '@/hooks/use-timeout-slot';
import { useTranslation } from "react-i18next";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useForm, Controller } from "react-hook-form";
import { camerasApi, nvrApi } from "@/lib/api";
import type {
  HolidayEntry,
  HolidayListConfig,
  HolidayScheduleConfig,
  RecordingScheduleDay,
} from "@/lib/api";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { IntegerInput } from "@/components/ui/integer-input";
import { Separator } from "@/components/ui/separator";
import {
  CalendarDays,
  Save,
  Loader2,
  CheckCircle2,
  XCircle,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { RECORDING_KIND_STYLE, recordingKind, recordingKindStyle } from "./recordingTypeColours";
import { NativeSelect } from '@/components/ui/native-select';
import { getApiErrorMessage } from "@/lib/api/errors";
import { isNotSupportedError } from "@/lib/api/liveRead";
import { keepTypedEntries } from "@/lib/keepTyped";
import { ErrorState } from "@/components/ui/empty-state";
import { CameraNotOffered } from "./CameraNotOffered";
import { useMayWrite } from "@/components/auth/writeAccess";

// ── Props ────────────────────────────────────────────────────────────────────

interface HolidaySchedulePanelProps {
  cameraId: string;
  nvrId?: string | null;
}

// ── Helpers ──────────────────────────────────────────────────────────────────

// Translation key suffixes for month abbreviations; translated at render site.
const MONTH_KEYS = [
  "jan", "feb", "mar", "apr", "may", "jun",
  "jul", "aug", "sep", "oct", "nov", "dec",
];

// ── Holidays form (react-hook-form via FormFieldArray) ──────────────────────

interface HolidaysFormValues {
  holidays: HolidayEntry[];
}

// ── Holiday Schedule Grid (reuses recording schedule visual pattern) ──────

// `labelKey` is a translation key suffix; translated at the render site.
const ACTION_COLORS: Record<string, { bg: string; border: string; labelKey: string }> = {
  continuous: { bg: RECORDING_KIND_STYLE.continuous.bar, border: RECORDING_KIND_STYLE.continuous.border, labelKey: "continuous" },
  motion: { bg: RECORDING_KIND_STYLE.motion.bar, border: RECORDING_KIND_STYLE.motion.border, labelKey: "motion" },
  alarm: { bg: RECORDING_KIND_STYLE.alarm.bar, border: RECORDING_KIND_STYLE.alarm.border, labelKey: "alarm" },
};

function parseTimeToFraction(time: string): number {
  const [h, m] = (time ?? "").split(":").map(Number);
  return ((h || 0) + (m || 0) / 60) / 24;
}

function HolidayScheduleGrid({ days }: { days: RecordingScheduleDay[] }) {
  const { t } = useTranslation("common");
  const sorted = useMemo(() => [...(days ?? [])].sort((a, b) => (a.id ?? 0) - (b.id ?? 0)), [days]);
  const DAY_NAMES = [
    t("HolidaySchedulePanel.days.mon"),
    t("HolidaySchedulePanel.days.tue"),
    t("HolidaySchedulePanel.days.wed"),
    t("HolidaySchedulePanel.days.thu"),
    t("HolidaySchedulePanel.days.fri"),
    t("HolidaySchedulePanel.days.sat"),
    t("HolidaySchedulePanel.days.sun"),
  ];

  return (
    <div className="space-y-1.5">
      {/* Hour ruler */}
      <div className="flex items-center gap-3">
        <span className="w-10 shrink-0" />
        <div className="relative flex-1 flex justify-between text-[10px] text-muted-foreground select-none">
          {[0, 3, 6, 9, 12, 15, 18, 21, 24].map((h) => (
            <span
              key={h}
              className="absolute -translate-x-1/2"
              style={{ left: `${(h / 24) * 100}%` }}
            >
              {String(h).padStart(2, "0")}
            </span>
          ))}
        </div>
      </div>

      <div className="mt-4 space-y-1">
        {sorted.map((day, idx) => {
          const dayIdx = (day.id ?? 0) - 1;
          const label = dayIdx >= 0 && dayIdx < DAY_NAMES.length ? DAY_NAMES[dayIdx] : `D${idx + 1}`;
          return (
            <div key={day.id ?? idx} className="flex items-center gap-3">
              <span className="w-10 shrink-0 text-xs font-medium text-muted-foreground">
                {label}
              </span>
              <div className="relative h-6 flex-1 rounded bg-muted/40 border border-border/40">
                {(day.time_blocks ?? []).map((block, bi) => {
                  const left = parseTimeToFraction(block.begin_time) * 100;
                  const right = parseTimeToFraction(block.end_time) * 100;
                  const width = Math.max(0, right - left);
                  if (width <= 0) return null;
                  const style = recordingKindStyle(block.record_type);
                  const kind = recordingKind(block.record_type);
                  const label = kind && kind in ACTION_COLORS ? t(`HolidaySchedulePanel.actions.${kind}`) : block.record_type;
                  return (
                    <div
                      // A block has no id in the reply: its times and place are its key.
                      key={`${block.begin_time}-${block.end_time}-${bi}`}
                      className={cn("absolute top-0.5 bottom-0.5 rounded-sm border", style.bar, style.border)}
                      style={{ left: `${left}%`, width: `${width}%` }}
                      title={`${label}: ${block.begin_time}, ${block.end_time}`}
                    />
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── Main Component ───────────────────────────────────────────────────────────

export default function HolidaySchedulePanel({ cameraId, nvrId }: HolidaySchedulePanelProps) {
  const { t } = useTranslation("common");
  const qc = useQueryClient();
  // The server's own rule for a change here (modules/cameras/api.py).
  const mayManage = useMayWrite("cameras.manage");

  // ── NVR Holiday Definitions ───────────────────────────────────────────────
  const {
    data: holidaysData,
    isLoading: holidaysLoading,
    error: holidaysError,
    refetch: refetchHolidays,
  } = useQuery({
    // The NVR page's own key and answer: a save on one place shows on the other.
    queryKey: ["nvr-holidays", nvrId],
    queryFn: () => nvrApi.getHolidays(nvrId!).then((r) => r.data as HolidayListConfig),
    enabled: !!nvrId,
    retry: false,
  });

  const holidaysForm = useForm<HolidaysFormValues>({
    defaultValues: { holidays: [] },
  });
  const watchedHolidays = holidaysForm.watch("holidays");
  const holidaysDirty = holidaysForm.formState.isDirty;

  // Not over what somebody is typing: the list is read again by itself, for example when the server was away.
  const holidaysRead = useRef<HolidaysFormValues["holidays"] | null>(null);
  useEffect(() => {
    if (!holidaysData?.holidays) return;
    const read = holidaysData.holidays.map((h) => ({ ...h }));
    const next = holidaysDirty ? keepTypedEntries(holidaysForm.getValues("holidays"), holidaysRead.current, read) : read;
    holidaysRead.current = read;
    holidaysForm.reset({ holidays: read });
    if (holidaysDirty) holidaysForm.setValue("holidays", next, { shouldDirty: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [holidaysData]);

  const [holidaySaveStatus, setHolidaySaveStatus] = useState<"idle" | "saving" | "success" | "error">("idle");
  const settle = useTimeoutSlot();

  const holidayMutation = useMutation({
    mutationFn: () => nvrApi.setHolidays(nvrId!, { holidays: holidaysForm.getValues("holidays") }),
    onMutate: () => {
      settle.cancel();
      setHolidaySaveStatus("saving");
    },
    onSuccess: () => {
      setHolidaySaveStatus("success");
      // Reset dirty flag without changing values
      holidaysForm.reset(holidaysForm.getValues());
      qc.invalidateQueries({ queryKey: ["nvr-holidays", nvrId] });
      settle.schedule(() => setHolidaySaveStatus("idle"), 2000);
    },
    onError: () => {
      setHolidaySaveStatus("error");
    },
  });

  // ── Camera Holiday Recording Schedule ─────────────────────────────────────
  const {
    data: scheduleData,
    isLoading: scheduleLoading,
    error: scheduleError,
    refetch: refetchSchedule,
  } = useQuery({
    queryKey: ["cameras", cameraId, "holiday-schedule"],
    queryFn: () => camerasApi.getHolidaySchedule(cameraId).then((r) => r.data as HolidayScheduleConfig),
    retry: false,
  });

  const [scheduleEnabled, setScheduleEnabled] = useState<boolean | null>(null);
  const schedEnabled = scheduleEnabled ?? scheduleData?.enabled ?? false;
  const schedDirty = scheduleEnabled !== null && scheduleEnabled !== scheduleData?.enabled;

  const scheduleMutation = useMutation({
    mutationFn: (config: HolidayScheduleConfig) =>
      camerasApi.setHolidaySchedule(cameraId, config),
    onSuccess: (saved) => {
      // The answer is the schedule as the camera has it now: letting go first put the old one back until the next read.
      const key = ["cameras", cameraId, "holiday-schedule"];
      if (Array.isArray(saved.data?.days)) qc.setQueryData(key, saved.data);
      else qc.invalidateQueries({ queryKey: key });
      setScheduleEnabled(null);
    },
  });

  const handleSaveSchedule = () => {
    if (!scheduleData) return;
    scheduleMutation.mutate({ ...scheduleData, enabled: schedEnabled });
  };

  return (
    <div className="space-y-6">
      {/* ── Section 1: Holiday Definitions (NVR-level) ──────────────────────── */}
      {nvrId && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-4">
            <div className="flex items-center gap-2">
              <CalendarDays className="h-5 w-5 text-muted-foreground" />
              <CardTitle className="text-base">{t("HolidaySchedulePanel.definitions.title")}</CardTitle>
            </div>
            <Badge variant="secondary" className="text-xs">
              {t("HolidaySchedulePanel.definitions.nvrLevel")}
            </Badge>
          </CardHeader>

          <CardContent className="space-y-4">
            {holidaysLoading ? (
              <div className="flex items-center justify-center py-8 text-muted-foreground">
                <Loader2 className="h-5 w-5 animate-spin mr-2" /> {t("HolidaySchedulePanel.definitions.loading")}
              </div>
            ) : holidaysError ? (
              // Not an empty list to fill in: saving it would replace the NVR's holidays.
              isNotSupportedError(holidaysError) ? (
                <CameraNotOffered error={holidaysError} />
              ) : (
                <ErrorState variant="compact" error={holidaysError} onRetry={() => void refetchHolidays()} />
              )
            ) : (
              <>
                <p className="text-xs text-muted-foreground">
                  {t("HolidaySchedulePanel.definitions.help")}
                </p>

                {/* No Add or Delete: the backend writes only the holidays the recorder already lists. */}
                {!holidaysData?.holidays?.length && (
                  <p className="py-4 text-center text-sm text-muted-foreground">{t("HolidaySchedulePanel.definitions.empty")}</p>
                )}
                <div className="space-y-2">
                  {watchedHolidays.map((holiday, index) => (
                    // Wraps on a phone: the start and end dates moved off-screen.
                    <div key={holiday.id} role="group" aria-label={holiday.name || t("HolidaySchedulePanel.definitions.namePlaceholder")} data-holiday={holiday.id} className="flex flex-wrap items-center gap-3 py-2 px-3 rounded-md border bg-muted/20">
                      <Controller
                        control={holidaysForm.control}
                        name={`holidays.${index}.enabled` as const}
                        render={({ field }) => (
                          <Switch
                            aria-label={t('enableNamed', { name: watchedHolidays?.[index]?.name || t('HolidaySchedulePanel.definitions.namePlaceholder') })}
                            checked={field.value}
                            onCheckedChange={field.onChange}
                            disabled={!mayManage}
                            className="shrink-0"
                          />
                        )}
                      />
                      <Controller
                        control={holidaysForm.control}
                        name={`holidays.${index}.name` as const}
                        render={({ field }) => (
                          <Input
                            aria-label={t("HolidaySchedulePanel.definitions.namePlaceholder")}
                            value={field.value}
                            onChange={field.onChange}
                            readOnly={!mayManage}
                            placeholder={t("HolidaySchedulePanel.definitions.namePlaceholder")}
                            className="h-8 text-sm flex-1 min-w-[8rem]"
                          />
                        )}
                      />

                      {(holiday.mode || "date") !== "date" ? (
                        // Set by week or month on the recorder: it has no dates to write.
                        <span className="text-xs text-muted-foreground">
                          {holiday.mode === "week" || holiday.mode === "month" ? t(`HolidaySchedulePanel.modes.${holiday.mode}`) : holiday.mode}
                        </span>
                      ) : (<>
                      {/* Start date */}
                      <div className="flex items-center gap-1 shrink-0">
                        <Controller
                          control={holidaysForm.control}
                          name={`holidays.${index}.start_month` as const}
                          render={({ field }) => (
                            <NativeSelect aria-label={t('HolidaySchedulePanel.definitions.startMonth')}
                              value={field.value}
                              onChange={(e) => field.onChange(Number(e.target.value))}
                              disabled={!mayManage}
                              className="h-8 px-2 text-xs"
                            >
                              {MONTH_KEYS.map((m, i) => (
                                <option key={i} value={i + 1}>{t(`HolidaySchedulePanel.months.${m}`)}</option>
                              ))}
                            </NativeSelect>
                          )}
                        />
                        <Controller
                          control={holidaysForm.control}
                          name={`holidays.${index}.start_day` as const}
                          render={({ field }) => (
                            <IntegerInput
                              aria-label={t('HolidaySchedulePanel.definitions.startDay')}
                              min={1}
                              max={31}
                              readOnly={!mayManage}
                              value={field.value}
                              onValueChange={(n) =>
                                field.onChange(n)
                              }
                              className="h-8 w-14 text-xs text-center"
                            />
                          )}
                        />
                      </div>

                      <span className="text-muted-foreground text-xs">-</span>

                      {/* End date */}
                      <div className="flex items-center gap-1 shrink-0">
                        <Controller
                          control={holidaysForm.control}
                          name={`holidays.${index}.end_month` as const}
                          render={({ field }) => (
                            <NativeSelect aria-label={t('HolidaySchedulePanel.definitions.endMonth')}
                              value={field.value}
                              onChange={(e) => field.onChange(Number(e.target.value))}
                              disabled={!mayManage}
                              className="h-8 px-2 text-xs"
                            >
                              {MONTH_KEYS.map((m, i) => (
                                <option key={i} value={i + 1}>{t(`HolidaySchedulePanel.months.${m}`)}</option>
                              ))}
                            </NativeSelect>
                          )}
                        />
                        <Controller
                          control={holidaysForm.control}
                          name={`holidays.${index}.end_day` as const}
                          render={({ field }) => (
                            <IntegerInput
                              aria-label={t('HolidaySchedulePanel.definitions.endDay')}
                              min={1}
                              max={31}
                              readOnly={!mayManage}
                              value={field.value}
                              onValueChange={(n) =>
                                field.onChange(n)
                              }
                              className="h-8 w-14 text-xs text-center"
                            />
                          )}
                        />
                      </div>
                      </>)}
                    </div>
                  ))}
                </div>

                {watchedHolidays.length > 0 && <div className="flex items-center justify-end pt-2">
                  <div className="flex items-center gap-2">
                    {holidaySaveStatus === "success" && (
                      <span role="status" className="flex items-center gap-1 text-xs text-success">
                        <CheckCircle2 className="h-3.5 w-3.5" /> {t("HolidaySchedulePanel.definitions.saved")}
                      </span>
                    )}
                    {holidaySaveStatus === "error" && (
                      <span role="alert" className="flex items-center gap-1 text-xs text-destructive">
                        <XCircle className="h-3.5 w-3.5" /> {getApiErrorMessage(holidayMutation.error, t("HolidaySchedulePanel.definitions.failed"))}
                      </span>
                    )}
                    <Button
                      size="sm"
                      disabled={!mayManage || !holidaysDirty || holidaySaveStatus === "saving"}
                      onClick={() => holidayMutation.mutate()}
                    >
                      {holidaySaveStatus === "saving" ? (
                        <Loader2 className="h-4 w-4 animate-spin mr-1" />
                      ) : (
                        <Save className="h-4 w-4 mr-1" />
                      )}
                      {t("HolidaySchedulePanel.definitions.saveHolidays")}
                    </Button>
                  </div>
                </div>}
              </>
            )}
          </CardContent>
        </Card>
      )}

      {/* ── Section 2: Holiday Recording Schedule (per-camera) ──────────────── */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-4">
          <div className="flex items-center gap-2">
            <CalendarDays className="h-5 w-5 text-muted-foreground" />
            <CardTitle className="text-base">{t("HolidaySchedulePanel.schedule.title")}</CardTitle>
          </div>
          {scheduleData && (
            <Badge variant={schedEnabled ? "default" : "secondary"} className="text-xs">
              {schedEnabled ? t("HolidaySchedulePanel.schedule.enabled") : t("HolidaySchedulePanel.schedule.disabled")}
            </Badge>
          )}
        </CardHeader>

        <CardContent className="space-y-5">
          {scheduleLoading ? (
            <div className="flex items-center justify-center py-8 text-muted-foreground">
              <Loader2 className="h-5 w-5 animate-spin mr-2" /> {t("HolidaySchedulePanel.schedule.loading")}
            </div>
          ) : scheduleError ? (
            isNotSupportedError(scheduleError) ? (
              <CameraNotOffered error={scheduleError} />
            ) : (
              <ErrorState variant="compact" error={scheduleError} onRetry={() => void refetchSchedule()} />
            )
          ) : scheduleData ? (
            <>
              <div className="flex items-center gap-3">
                <Switch
                  aria-label={t("HolidaySchedulePanel.schedule.enableLabel")}
                  checked={schedEnabled}
                  onCheckedChange={setScheduleEnabled}
                  disabled={!mayManage || scheduleMutation.isPending}
                />
                <Label className="text-sm">{t("HolidaySchedulePanel.schedule.enableLabel")}</Label>
              </div>

              <Separator />

              <div className={cn(!schedEnabled && "opacity-40 pointer-events-none select-none")}>
                <HolidayScheduleGrid days={scheduleData.days} />
              </div>

              <Separator />

              {/* Legend */}
              <div className="flex items-center gap-4 flex-wrap">
                {Object.entries(ACTION_COLORS).map(([key, val]) => (
                  <div key={key} className="flex items-center gap-1.5">
                    <span className={cn("inline-block h-3 w-6 rounded-sm border", val.bg, val.border)} />
                    <span className="text-xs text-muted-foreground">{t(`HolidaySchedulePanel.actions.${val.labelKey}`)}</span>
                  </div>
                ))}
              </div>

              {/* Save */}
              <div className="flex justify-end pt-1">
                <Button
                  size="sm"
                  onClick={handleSaveSchedule}
                  disabled={!mayManage || !schedDirty || scheduleMutation.isPending}
                >
                  {scheduleMutation.isPending ? (
                    <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                  ) : (
                    <Save className="mr-2 h-4 w-4" />
                  )}
                  {t("HolidaySchedulePanel.schedule.save")}
                </Button>
              </div>

              {scheduleMutation.isSuccess && !schedDirty && (
                <p role="status" className="text-xs text-success">{t("HolidaySchedulePanel.schedule.saveSuccess")}</p>
              )}
              {scheduleMutation.isError && (
                <p role="alert" className="text-xs text-destructive">{getApiErrorMessage(scheduleMutation.error, t("HolidaySchedulePanel.schedule.saveError"))}</p>
              )}
            </>
          ) : (
            <p className="text-sm text-muted-foreground text-center py-4">
              {t("HolidaySchedulePanel.schedule.unavailable")}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
