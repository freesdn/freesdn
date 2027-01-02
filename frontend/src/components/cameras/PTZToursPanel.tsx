// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN, PTZ Tours (Patrols) Panel
 *
 * Lets users view, create, edit, start/stop PTZ patrol tours.
 * Each tour has an ordered list of preset stops with dwell time and speed.
 * Running and stopping a tour needs `cameras.ptz`; editing and deleting one
 * needs `cameras.manage_ptz` (see ./cameraPermissions).
 */

import { useState, useEffect, useMemo, useRef } from "react";
import { useTimeoutSlot } from '@/hooks/use-timeout-slot';
import { useTranslation } from "react-i18next";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useForm, Controller } from "react-hook-form";
import { keepTyped } from "@/lib/keepTyped";
import { camerasApi } from "@/lib/api";
import type { PTZPatrol, PTZPatrolAction } from "@/lib/api";
import type { PTZTourWriteResult } from "@/lib/api/cameras";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { ErrorState } from "@/components/ui/empty-state";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { IntegerInput } from "@/components/ui/integer-input";
import { Switch } from "@/components/ui/switch";
import { Separator } from "@/components/ui/separator";
import { Slider } from "@/components/ui/slider";
import { FormFieldArray } from "@/components/ui/form-field-array";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { useCameraControlPermissions } from "./cameraPermissions";
import { DisabledReason } from "@/components/ui/disabled-reason";
import {
  Route,
  Play,
  Square,
  Trash2,
  Save,
  Loader2,
  ChevronDown,
  ChevronUp,
  CheckCircle2,
  XCircle,
  Pencil,
} from "lucide-react";
import { getApiErrorMessage } from "@/lib/api/errors";

// ── Props ────────────────────────────────────────────────────────────────────

interface PTZToursPanelProps {
  cameraId: string;
  isOnline: boolean;
}

// ── Tour form types ──────────────────────────────────────────────────────────

interface TourFormValues {
  name: string;
  enabled: boolean;
  actions: PTZPatrolAction[];
}

// ── Tour Card ────────────────────────────────────────────────────────────────

function TourCard({
  tour,
  cameraId,
  isOnline,
}: {
  tour: PTZPatrol;
  cameraId: string;
  isOnline: boolean;
}) {
  const { t } = useTranslation(["common", "cameras"]);
  const qc = useQueryClient();
  const { canPtz, canManagePtz, liveBlocked } = useCameraControlPermissions();
  const [editing, setEditing] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [saveStatus, setSaveStatus] = useState<"idle" | "saving" | "success" | "error">("idle");
  const settle = useTimeoutSlot();
  const runReason = canPtz ? undefined : t("CameraPermissions.needsPtzTour");
  // Read-only mode refuses starting a patrol; Stop tour still goes through, so a camera is never left on patrol.
  const startReason = runReason ?? (liveBlocked ? t("CameraPermissions.readOnlyTour") : undefined);
  const manageReason = canManagePtz ? undefined : t("CameraPermissions.needsManagePtzTour");

  const tourForm = useForm<TourFormValues>({
    defaultValues: {
      name: tour.name,
      enabled: tour.enabled,
      actions: tour.actions.map((a) => ({ ...a })),
    },
  });
  const watchedActions = tourForm.watch("actions");
  const watchedEnabled = tourForm.watch("enabled");

  // Compute the next id so newly-added stops keep stable ids (matches the
  // previous Math.max(...actions.map(a => a.id)) + 1 logic).
  const nextActionId = useMemo(
    () => (watchedActions.length > 0 ? Math.max(...watchedActions.map((a) => a.id)) + 1 : 1),
    [watchedActions],
  );

  // Not over what somebody is typing: the tours are read again by themselves, for example when the server was away.
  // The stops are one value: their order is the tour, and the camera numbers them by it.
  const { isDirty } = tourForm.formState;
  const tourRead = useRef<TourFormValues | null>(null);
  useEffect(() => {
    const read = { name: tour.name, enabled: tour.enabled, actions: tour.actions.map((a) => ({ ...a })) };
    const next = isDirty ? keepTyped(tourForm.getValues(), tourRead.current, read) : read;
    tourRead.current = read;
    tourForm.reset(read);
    if (isDirty) (["name", "enabled", "actions"] as const).forEach((key) => tourForm.setValue(key, next[key], { shouldDirty: true }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tour]);

  // A save, start or stop the camera refused answers 200 with `success: false` (the backend's response model keeps
  // only the flag and the camera's HTTP status). Until 2026-12-08 that read as done.
  const cameraAccepted = <T extends { data: PTZTourWriteResult }>(res: T): T => {
    if (res.data.success === false) {
      throw new Error(
        res.data.status_code
          ? t("PTZToursPanel.refusedCode", { code: res.data.status_code })
          : t("PTZToursPanel.refused"),
      );
    }
    return res;
  };

  const saveMutation = useMutation({
    mutationFn: () => {
      const v = tourForm.getValues();
      return camerasApi.setPTZTour(cameraId, tour.id, {
        name: v.name,
        enabled: v.enabled,
        actions: v.actions.map(({ preset_id, dwell, speed }) => ({ preset_id, dwell, speed })),
      }).then(cameraAccepted);
    },
    onMutate: () => {
      settle.cancel();
      setSaveStatus("saving");
    },
    onSuccess: () => {
      setSaveStatus("success");
      // Saved: from here on the form follows the camera again.
      tourForm.reset(tourForm.getValues());
      setEditing(false);
      qc.invalidateQueries({ queryKey: ["camera", cameraId, "ptz-tours"] });
      settle.schedule(() => setSaveStatus("idle"), 2000);
    },
    onError: () => setSaveStatus("error"),
  });

  const deleteMutation = useMutation({
    mutationFn: () => camerasApi.deletePTZTour(cameraId, tour.id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["camera", cameraId, "ptz-tours"] }),
  });

  const startMutation = useMutation({
    mutationFn: () => camerasApi.startPTZTour(cameraId, tour.id).then(cameraAccepted),
  });

  const stopMutation = useMutation({
    mutationFn: () => camerasApi.stopPTZTour(cameraId, tour.id).then(cameraAccepted),
  });
  // A start and a stop in flight together race on the camera: one command at a time per tour.
  const commandPending = startMutation.isPending || stopMutation.isPending;

  return (
    <Card>
      {/* Wraps: in the narrow column Stop, Edit and Delete ran off the page */}
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0 pb-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <Route className="h-4 w-4 shrink-0 text-muted-foreground" />
          {editing ? (
            <Controller
              control={tourForm.control}
              name="name"
              render={({ field }) => (
                <Input aria-label={t('common:nameLabel')}
                  value={field.value}
                  onChange={field.onChange}
                  className="h-7 text-sm w-40"
                />
              )}
            />
          ) : (
            <CardTitle className="min-w-0 break-words text-sm font-medium">
              {tour.name || t("PTZToursPanel.tourFallbackName", { id: tour.id })}
            </CardTitle>
          )}
          <Badge variant={watchedEnabled ? "default" : "secondary"} className="text-[10px]">
            {watchedEnabled ? t("PTZToursPanel.enabled") : t("PTZToursPanel.disabled")}
          </Badge>
          <Badge variant="outline" className="text-[10px]">
            {tour.actions.length === 1
              ? t("PTZToursPanel.stepCount_one", { count: tour.actions.length })
              : t("PTZToursPanel.stepCount_other", { count: tour.actions.length })}
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {/* Start/Stop: cameras.ptz */}
          <DisabledReason reason={startReason}>
            <Button
              variant="outline"
              size="sm"
              className="h-7 text-xs gap-1"
              disabled={!isOnline || !tour.enabled || !canPtz || liveBlocked || commandPending}
              aria-label={t('cameras:rowAction', { action: t('PTZToursPanel.actions.start'), row: tour.name })}
              onClick={() => startMutation.mutate()}
            >
              {startMutation.isPending ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <Play className="h-3 w-3" />
              )}
              {t("PTZToursPanel.actions.start")}
            </Button>
          </DisabledReason>
          <DisabledReason reason={runReason}>
            <Button
              variant="outline"
              size="sm"
              className="h-7 text-xs gap-1"
              disabled={!isOnline || !canPtz || commandPending}
              aria-label={t('cameras:rowAction', { action: t('PTZToursPanel.actions.stop'), row: tour.name })}
              onClick={() => stopMutation.mutate()}
            >
              {stopMutation.isPending ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <Square className="h-3 w-3" />
              )}
              {t("PTZToursPanel.actions.stop")}
            </Button>
          </DisabledReason>

          {/* Edit and delete change the tour for every viewer: cameras.manage_ptz */}
          <DisabledReason reason={manageReason}>
            <Button
              variant="ghost"
              size="icon"
              className="h-7 w-7"
              disabled={!canManagePtz}
              aria-label={t('cameras:rowAction', { action: t('PTZToursPanel.actions.edit'), row: tour.name })} title={t("PTZToursPanel.actions.edit")}
              onClick={() => setEditing(!editing)}
            >
              <Pencil className="h-3.5 w-3.5" />
            </Button>
          </DisabledReason>
          <DisabledReason reason={manageReason}>
            <Button
              variant="ghost"
              size="icon"
              className="h-7 w-7 text-destructive"
              disabled={!canManagePtz}
              aria-label={t('cameras:rowAction', { action: t('PTZToursPanel.actions.delete'), row: tour.name })} title={t("PTZToursPanel.actions.delete")}
              onClick={() => setConfirmDelete(true)}
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </DisabledReason>
        </div>
      </CardHeader>

      {/* Start, stop and delete run from the header: their failure is shown here, with the reason. */}
      {(() => {
        const failed = [startMutation, stopMutation, deleteMutation].find((m) => m.isError);
        if (failed) {
          return (
            <CardContent className="pt-0">
              <p role="alert" className="flex items-center gap-1 text-xs text-destructive">
                <XCircle className="h-3.5 w-3.5 shrink-0" /> {getApiErrorMessage(failed.error)}
              </p>
            </CardContent>
          );
        }
        // The later of an accepted start or stop: the camera accepted the command (it does not report the tour running).
        const accepted = [startMutation, stopMutation]
          .filter((m) => m.isSuccess)
          .sort((a, b) => b.submittedAt - a.submittedAt)[0];
        return accepted ? (
          <CardContent className="pt-0">
            <p role="status" className="flex items-center gap-1 text-xs text-muted-foreground">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-success" />
              {accepted === startMutation ? t("PTZToursPanel.startAccepted") : t("PTZToursPanel.stopAccepted")}
            </p>
          </CardContent>
        ) : null;
      })()}

      <AlertDialog open={confirmDelete} onOpenChange={(o) => { if (!deleteMutation.isPending) setConfirmDelete(o); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("PTZToursPanel.confirmDelete")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("PTZToursPanel.confirmDeleteDescription", {
                name: tour.name || t("PTZToursPanel.tourFallbackName", { id: tour.id }),
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => deleteMutation.mutate()}
            >
              {t("PTZToursPanel.actions.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {editing && canManagePtz && (
        <CardContent className="space-y-3 pt-0">
          <div className="flex items-center gap-3">
            <Controller
              control={tourForm.control}
              name="enabled"
              render={({ field }) => (
                <Switch aria-label={t("PTZToursPanel.enabled")} checked={field.value} onCheckedChange={field.onChange} />
              )}
            />
            <Label className="text-sm">{t("PTZToursPanel.enabled")}</Label>
          </div>

          <Separator />

          <FormFieldArray<TourFormValues, "actions">
            control={tourForm.control}
            name="actions"
            defaultItem={{ id: nextActionId, preset_id: 1, dwell: 10, speed: 50 }}
            addLabel={t("PTZToursPanel.addStop")}
            maxItems={32}
            showCount={false}
            emptyState={{
              icon: Route,
              title: t("PTZToursPanel.emptyStops.title"),
              description: t("PTZToursPanel.emptyStops.description"),
            }}
          >
            {(_item, index, { remove, move, isFirst, isLast }) => {
              const watched = watchedActions[index];
              return (
                <div className="flex flex-wrap items-center gap-2 py-1.5 px-3 rounded-md border bg-muted/20">
                  {/* Reorder arrows */}
                  <div className="flex flex-col gap-0.5 shrink-0">
                    <Button aria-label={t('common:moveUp')} title={t('common:moveUp')}
                      variant="ghost"
                      size="icon"
                      className="h-5 w-5"
                      disabled={isFirst}
                      onClick={() => move(index - 1)}
                    >
                      <ChevronUp className="h-3 w-3" />
                    </Button>
                    <Button aria-label={t('common:moveDown')} title={t('common:moveDown')}
                      variant="ghost"
                      size="icon"
                      className="h-5 w-5"
                      disabled={isLast}
                      onClick={() => move(index + 1)}
                    >
                      <ChevronDown className="h-3 w-3" />
                    </Button>
                  </div>

                  {/* Step number */}
                  <span className="text-xs text-muted-foreground font-mono w-6 shrink-0 text-center">
                    #{index + 1}
                  </span>

                  {/* Preset ID */}
                  <div className="shrink-0 space-y-0">
                    <Label className="text-[10px] text-muted-foreground">{t("PTZToursPanel.fields.preset")}</Label>
                    <Controller
                      control={tourForm.control}
                      name={`actions.${index}.preset_id` as const}
                      render={({ field }) => (
                        <IntegerInput aria-label={t('PTZToursPanel.fields.preset')}
                          min={1}
                          max={255}
                          value={field.value}
                          onValueChange={(n) =>
                            field.onChange(n)
                          }
                          className="h-7 w-16 text-xs"
                        />
                      )}
                    />
                  </div>

                  {/* Dwell time */}
                  <div className="shrink-0 space-y-0">
                    <Label className="text-[10px] text-muted-foreground">{t("PTZToursPanel.fields.dwell")}</Label>
                    <Controller
                      control={tourForm.control}
                      name={`actions.${index}.dwell` as const}
                      render={({ field }) => (
                        <IntegerInput aria-label={t('PTZToursPanel.fields.dwell')}
                          min={1}
                          max={300}
                          value={field.value}
                          onValueChange={(n) =>
                            field.onChange(n)
                          }
                          className="h-7 w-16 text-xs"
                        />
                      )}
                    />
                  </div>

                  {/* Speed */}
                  <div className="flex-1 space-y-0 min-w-[7rem]">
                    <div className="flex items-center justify-between">
                      <Label className="text-[10px] text-muted-foreground">{t("PTZToursPanel.fields.speed")}</Label>
                      <span className="text-[10px] font-mono text-muted-foreground">
                        {watched?.speed ?? 0}
                      </span>
                    </div>
                    <Controller
                      control={tourForm.control}
                      name={`actions.${index}.speed` as const}
                      render={({ field }) => (
                        <Slider
                          min={1}
                          max={100}
                          step={1}
                          value={[field.value]}
                          onValueChange={([v]) => field.onChange(v)}
                          className="w-full"
                        />
                      )}
                    />
                  </div>

                  {/* Remove */}
                  <Button aria-label={t('common:remove')} title={t('common:remove')}
                    variant="ghost"
                    size="icon"
                    className="h-7 w-7 shrink-0 text-destructive"
                    onClick={() => remove()}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              );
            }}
          </FormFieldArray>

          <div className="flex items-center justify-end pt-2">
            <div className="flex items-center gap-2">
              {saveStatus === "success" && (
                <span role="status" className="flex items-center gap-1 text-xs text-success">
                  <CheckCircle2 className="h-3.5 w-3.5" /> {t("PTZToursPanel.status.saved")}
                </span>
              )}
              {saveStatus === "error" && (
                <span role="alert" className="flex items-center gap-1 text-xs text-destructive">
                  <XCircle className="h-3.5 w-3.5" /> {getApiErrorMessage(saveMutation.error, t("PTZToursPanel.status.failed"))}
                </span>
              )}
              <Button
                size="sm"
                disabled={saveStatus === "saving" || watchedActions.length === 0}
                onClick={() => saveMutation.mutate()}
              >
                {saveStatus === "saving" ? (
                  <Loader2 className="h-4 w-4 animate-spin mr-1" />
                ) : (
                  <Save className="h-4 w-4 mr-1" />
                )}
                {t("PTZToursPanel.actions.saveTour")}
              </Button>
            </div>
          </div>
        </CardContent>
      )}
    </Card>
  );
}

// ── Main Panel ───────────────────────────────────────────────────────────────

export default function PTZToursPanel({ cameraId, isOnline }: PTZToursPanelProps) {
  const { t } = useTranslation("common");
  const { data: toursRes, isLoading, error, refetch } = useQuery({
    queryKey: ["camera", cameraId, "ptz-tours"],
    queryFn: () => camerasApi.getPTZTours(cameraId),
    enabled: isOnline,
  });

  const rawData = toursRes?.data;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const tours: PTZPatrol[] = Array.isArray(rawData) ? rawData : (rawData as any)?.patrols ?? [];

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0 pb-3">
        <div className="flex items-center gap-2">
          <Route className="h-5 w-5 shrink-0 text-muted-foreground" />
          <CardTitle className="text-base">{t("PTZToursPanel.title")}</CardTitle>
        </div>
        {/* Counted only once read: a camera that is off is not asked */}
        {isOnline && toursRes && !error && (
          <Badge variant="outline" className="shrink-0 whitespace-nowrap text-xs">
            {tours.length === 1
              ? t("PTZToursPanel.tourCount_one", { count: tours.length })
              : t("PTZToursPanel.tourCount_other", { count: tours.length })}
          </Badge>
        )}
      </CardHeader>

      <CardContent className="space-y-4">
        {!isOnline ? (
          <p className="text-sm text-muted-foreground text-center py-6">{t("PTZToursPanel.offline")}</p>
        ) : isLoading ? (
          <div className="flex items-center justify-center py-8 text-muted-foreground">
            <Loader2 className="h-5 w-5 animate-spin mr-2" /> {t("PTZToursPanel.loading")}
          </div>
        ) : error ? (
          <ErrorState variant="compact" error={error} onRetry={() => void refetch()} />
        ) : tours.length === 0 ? (
          <p className="text-sm text-muted-foreground text-center py-6">
            {t("PTZToursPanel.empty")}
          </p>
        ) : (
          <div className="space-y-3">
            {tours.map((tour) => (
              <TourCard
                key={tour.id}
                tour={tour}
                cameraId={cameraId}
                isOnline={isOnline}
              />
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
