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

  /** What a browser does on ctrl+click: the options change, then one change event. */
  const pick = (...names: string[]) => {
    const select = screen.getByLabelText(/no selection means all policies/);
    for (const name of names)
      within(select).getByRole<HTMLOptionElement>("option", { name }).selected =
        true;
    fireEvent.change(select);
  };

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
      screen.getByRole("option", { name: "Not in the list (camera-p…)" }),
    ).toBeInTheDocument();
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
      "Report service unavailable",
    );
    expect(
      screen.queryByText("No reports have been generated."),
    ).not.toBeInTheDocument();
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
