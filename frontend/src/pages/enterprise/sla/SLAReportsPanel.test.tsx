// SPDX-License-Identifier: AGPL-3.0-only
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { renderWithProviders } from "@/test-utils";
import { SLAReportsPanel } from "./SLAReportsPanel";

const mock = vi.hoisted(() => ({
  canWrite: true,
  api: {
    list: vi.fn(),
    generate: vi.fn(),
    download: vi.fn(),
    schedules: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    deliveries: vi.fn(),
    cancel: vi.fn(),
  },
  providers: vi.fn(),
}));
vi.mock("@/lib/api/slaReports", () => ({
  slaReportsApi: { ...mock.api, emailProviders: mock.providers },
}));
vi.mock("@/stores/authStore", () => ({
  useAuthStore: (selector: (state: unknown) => unknown) =>
    selector({
      user: { id: "reader", organization_id: "org" },
      hasPermission: () => mock.canWrite,
    }),
}));

beforeEach(() => {
  vi.clearAllMocks();
  mock.canWrite = true;
  mock.api.list.mockResolvedValue({ data: { reports: [], total: 0 } });
  mock.api.schedules.mockResolvedValue({ data: { schedules: [], total: 0 } });
  mock.api.deliveries.mockResolvedValue({ data: [] });
  mock.api.create.mockResolvedValue({ data: { id: "schedule" } });
  mock.api.cancel.mockResolvedValue({ data: {} });
  mock.providers.mockResolvedValue({ data: [] });
});

describe("SLA report operator controls", () => {
  it("never silently opts new schedules into email", async () => {
    renderWithProviders(<SLAReportsPanel policies={[]} />);
    expect(
      screen.getByLabelText("Send email notices for future scheduled reports"),
    ).not.toBeChecked();
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Monthly" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create schedule" }));
    await waitFor(() =>
      expect(mock.api.create).toHaveBeenCalledWith(
        expect.objectContaining({
          name: "Monthly",
          delivery_enabled: false,
          delivery_provider_id: null,
          recipients: [],
        }),
      ),
    );
  });

  const policies = [
    { id: "first", name: "HQ health" },
    { id: "second", name: "Lobby uptime" },
  ] as never[];

  const pick = (...names: string[]) => {
    const group = screen.getByRole("group", { name: /no selection means all policies/ });
    for (const name of names) fireEvent.click(within(group).getByRole("checkbox", { name }));
  };

  it("one more click adds a policy and does not drop the others", () => {
    renderWithProviders(<SLAReportsPanel policies={policies} />);
    const report = screen.getByRole("group", { name: "Report policies" });
    expect(report).toHaveAccessibleDescription("No selection means all accessible policies.");
    for (const name of ["Lobby uptime", "HQ health"]) fireEvent.click(within(report).getByRole("checkbox", { name }));
    for (const box of within(report).getAllByRole("checkbox")) expect(box).toBeChecked();
    fireEvent.click(within(report).getByRole("checkbox", { name: "HQ health" }));
    expect(within(report).getByRole("checkbox", { name: "HQ health" })).not.toBeChecked();
    expect(within(report).getByRole("checkbox", { name: "Lobby uptime" })).toBeChecked();
  });

  it("picks the policies of a schedule by name", async () => {
    renderWithProviders(<SLAReportsPanel policies={policies} />);
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Selected policies" },
    });
    pick("HQ health", "Lobby uptime");
    fireEvent.click(screen.getByRole("button", { name: "Create schedule" }));
    await waitFor(() =>
      expect(mock.api.create).toHaveBeenCalledWith(
        expect.objectContaining({ sla_policy_ids: ["first", "second"] }),
      ),
    );
  });

  it("keeps a stored policy the list does not carry when the schedule is edited", async () => {
    mock.api.schedules.mockResolvedValue({
      data: {
        schedules: [
          {
            id: "s-1",
            name: "Monthly",
            frequency: "monthly",
            day_of_week: 0,
            day_of_month: 1,
            timezone: "UTC",
            time_of_day: "09:00",
            enabled: true,
            recipients: [],
            sla_policy_ids: ["first", "camera-policy-1"],
            delivery_enabled: false,
            delivery_provider_id: null,
          },
        ],
        total: 1,
      },
    });
    mock.api.update.mockResolvedValue({ data: { id: "s-1" } });
    renderWithProviders(<SLAReportsPanel policies={policies} />);
    fireEvent.click(await screen.findByRole("button", { name: /^Edit/ }));
    expect(
      screen.getByRole("checkbox", { name: "Not in the list (camera-p…)" }),
    ).toBeChecked();
    pick("Lobby uptime");
    fireEvent.click(screen.getByRole("button", { name: /^Save/ }));
    await waitFor(() => expect(mock.api.update).toHaveBeenCalledTimes(1));
    expect(mock.api.update.mock.calls[0][1].sla_policy_ids).toEqual([
      "first",
      "second",
      "camera-policy-1",
    ]);
  });

  it("explains unknown acceptance and offers no unsafe resend", async () => {
    mock.api.deliveries.mockResolvedValue({
      data: [
        {
          id: "delivery",
          recipient_email: "reader@example.test",
          state: "unknown",
          attempts: 1,
          error_code: "worker_interrupted",
        },
      ],
    });
    renderWithProviders(<SLAReportsPanel policies={[]} />, {
      initialPath: "/sla/reports?report=report-id",
    });
    // The state is shown by its translated label, and the backend's code stays
    // visible for relay-log correlation.
    expect(await screen.findByText("Unknown")).toBeInTheDocument();
    expect(screen.getByText("Code: worker_interrupted")).toBeInTheDocument();
    expect(
      screen.getByText(/does not prove inbox delivery/),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /resend|cancel pending/i }),
    ).not.toBeInTheDocument();
    expect(mock.api.deliveries).toHaveBeenCalledWith("report-id");
  });

  it("lets operators cancel only pending delivery", async () => {
    mock.api.deliveries.mockResolvedValue({
      data: [
        {
          id: "delivery",
          recipient_email: "reader@example.test",
          state: "retry",
          attempts: 1,
          next_attempt_at: "2026-09-23T16:00:00Z",
        },
      ],
    });
    renderWithProviders(<SLAReportsPanel policies={[]} />, {
      initialPath: "/sla/reports?report=report-id",
    });
    fireEvent.click(
      await screen.findByRole("button", { name: "Cancel pending delivery" }),
    );
    await waitFor(() =>
      expect(mock.api.cancel).toHaveBeenCalledWith("report-id", "delivery"),
    );
  });

  it("does not fetch provider settings or delivery recipients for read-only users", async () => {
    mock.canWrite = false;
    renderWithProviders(<SLAReportsPanel policies={[]} />, {
      initialPath: "/sla/reports?report=report-id",
    });
    expect(
      await screen.findByText("No reports have been generated."),
    ).toBeInTheDocument();
    expect(mock.providers).not.toHaveBeenCalled();
    expect(mock.api.deliveries).not.toHaveBeenCalled();
    expect(
      screen.queryByRole("button", { name: "Create schedule" }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Download linked report" }),
    ).toBeInTheDocument();
  });

  it("reports fetch failures instead of claiming the archive is empty", async () => {
    mock.api.list.mockRejectedValue(new Error("Report service unavailable"));
    renderWithProviders(<SLAReportsPanel policies={[]} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The reports could not be loaded.",
    );
    expect(
      screen.queryByText("No reports have been generated."),
    ).not.toBeInTheDocument();
    // Nor a count of what was never read.
    await screen.findByText("No report schedules.");
    expect(screen.getAllByText("0 results")).toHaveLength(1);
  });

  it("counts nothing while it still reads", () => {
    mock.api.list.mockReturnValue(new Promise(() => {}));
    mock.api.schedules.mockReturnValue(new Promise(() => {}));
    renderWithProviders(<SLAReportsPanel policies={[]} />);
    expect(screen.getByText("Loading reports…")).toBeInTheDocument();
    expect(screen.queryByText("0 results")).not.toBeInTheDocument();
  });

  // Every error stood above the first card: a refused schedule, saved far below, looked as if nothing had happened.
  it("says why a schedule was refused next to the form", async () => {
    mock.api.create.mockRejectedValue({
      isAxiosError: true,
      response: { status: 422, data: { error: { code: 422, message: "Unknown timezone" } } },
    });
    renderWithProviders(<SLAReportsPanel policies={[]} />);
    const name = screen.getByLabelText("Name");
    fireEvent.change(name, { target: { value: "Monthly" } });
    fireEvent.click(screen.getByRole("button", { name: "Create schedule" }));
    const alert = await screen.findByText("Unknown timezone");
    expect(name.closest("form")).toContainElement(alert);
  });

  it("says why a report of a single day written as one date cannot be made", () => {
    renderWithProviders(<SLAReportsPanel policies={[]} />);
    const end = screen.getByLabelText("Report end");
    fireEvent.change(screen.getByLabelText("Report start"), { target: { value: "2026-12-20" } });
    fireEvent.change(end, { target: { value: "2026-12-20" } });
    // The button was dead without a word.
    expect(screen.getByRole("button", { name: "Generate" })).toBeDisabled();
    expect(end).toHaveAccessibleDescription("The end must be later than the start. For one day, choose the day after it.");
    fireEvent.change(end, { target: { value: "2026-12-21" } });
    expect(screen.getByRole("button", { name: "Generate" })).toBeEnabled();
    expect(end).not.toHaveAccessibleDescription();
  });

  it("names the report and the schedule on their buttons, and opens an edit at its form", async () => {
    mock.api.list.mockResolvedValue({
      data: {
        reports: [
          { id: "r-1", title: "November", format: "pdf", period_start: "2026-11-01T00:00:00Z", period_end: "2026-12-01T00:00:00Z", generated_at: "2026-12-01T09:00:00Z" },
        ],
        total: 1,
      },
    });
    mock.api.schedules.mockResolvedValue({
      data: {
        schedules: [
          { id: "s-1", name: "Weekly HQ", frequency: "weekly", day_of_week: 0, day_of_month: 1, timezone: "UTC", time_of_day: "09:00", enabled: true, recipients: [], sla_policy_ids: [], delivery_enabled: false, delivery_provider_id: null },
        ],
        total: 1,
      },
    });
    renderWithProviders(<SLAReportsPanel policies={[]} />);
    expect(await screen.findByRole("button", { name: "Download PDF: November" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delivery status: November" })).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Pause: Weekly HQ" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Edit.*: Weekly HQ$/ }));
    await waitFor(() => expect(screen.getByLabelText("Name")).toHaveFocus());
    expect(screen.getByLabelText("Name")).toHaveValue("Weekly HQ");
  });

  it("survives list envelopes without the expected arrays", async () => {
    // A bare list (or any body missing `reports` / `schedules`) used to throw
    // on `.length` during render and take the whole SLA page down.
    mock.api.list.mockResolvedValue({ data: [] });
    mock.api.schedules.mockResolvedValue({ data: { items: [] } });
    renderWithProviders(<SLAReportsPanel policies={[]} />);
    expect(
      await screen.findByText("No reports have been generated."),
    ).toBeInTheDocument();
    expect(await screen.findByText("No report schedules.")).toBeInTheDocument();
  });
});
