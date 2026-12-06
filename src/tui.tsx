/** @jsxImportSource @opentui/solid */
// TUI companion for opencode-v2-security.
//
// User-facing half of the notification design: the server plugin cannot
// publish toasts (its context has only `event.subscribe`), and it must not
// report state through a session message because every message type is
// model-visible. Instead the server emits ephemeral RPC events
// (`src/bypass-rpc.ts`); this companion turns them into toasts and keeps a
// persistent permission/bypass indicator right above the composer.
//
// Still build-free: the TUI host compiles this .tsx at load time (runtime
// solid transform). The published package declares the Solid/OpenTUI runtime
// as peers so the npm loader installs them alongside this plugin.
//
// Freshness model — the server snapshot is authoritative:
//
// - The RPC events are ephemeral and pushed only for the session that was
//   mutated; descendants that inherit the change through their parent chain
//   (bypass leases and the permission ceiling both propagate) get no event
//   of their own. Every event therefore also triggers a `status` pull for
//   the rest of the session's family.
// - `rpc.events.on` rides the shared event stream: when that stream restarts
//   (server reconnect, stalled-stream watchdog, subscription overflow) the
//   subscription's async iterator finishes and the handler silently stops
//   firing. `data.on("server.connected")` is published by the host's own
//   reconnect loop, so it is used to re-subscribe the RPC handlers and to
//   re-pull every tracked session.
// - Lifecycle events re-pull too: `session.compaction.ended` (the visible
//   session may be showing pre-compaction state), `session.created` /
//   `session.forked` (a child inherits the parent's bypass/permission),
//   `session.moved` (the session's location — and therefore the owning
//   plugin instance — changed), and `session.deleted` (drop the entry).
// - A status reply applies only while it is the newest pull and no event
//   arrived after it started, so a stale reply can never overwrite fresher
//   event state (`src/indicator-refresh.ts`).
// - The server snapshot/event `expiresAt` field drives a per-session
//   deadline timer (single-shot, rescheduled on every update, never a poll):
//   when a finite bypass lease reaches its deadline without an event — a
//   dropped emit, a dead subscription, a silent queue overflow — the timer
//   resubscribes the RPC handlers and pulls a fresh snapshot. Entries that
//   cannot prove freshness render "[Security state unknown]" rather than a
//   confident claim (e.g. a stale [Bypass mode] after the bypass expired).
import { createEffect, For, Show } from "solid-js"
import type { Plugin } from "@opencode-ai/plugin/tui"
import { BypassRpc, type BypassChangedData, type BypassPermissionData, type BypassStatusData } from "./bypass-rpc"
import {
  allIsOff,
  segmentsFor,
  type IndicatorState,
  type IndicatorTheme,
} from "./indicator"
import { StatusRevisions, sessionsToRefresh } from "./indicator-refresh"
import { securityModeLabel } from "./permissions"

type Context = Plugin.Context

type Location = { directory: string; workspaceID?: string }

/** Structural slice of the lifecycle events consumed below, verified against
 *  the generated V2Event union (@opencode/client): SessionCreated carries
 *  `data.location`, SessionForked carries top-level `location` only, and
 *  SessionMoved carries `data.location`; all carry `data.sessionID`, and
 *  `server.connected`/`session.compaction.ended`/`session.deleted` follow
 *  the same envelope. */
type SessionLifecycleEvent = {
  readonly data?: {
    readonly sessionID?: string
    readonly location?: Location
  }
  readonly location?: Location
}

type Toast = { title: string; message: string; variant: "info" | "success" | "warning" | "error"; duration: number }

/** Compact human duration for toast copy ("in 90s", "in 2m", "in 1h"). */
function formatDuration(ms: number): string {
  const sec = Math.round(ms / 1000)
  if (sec < 90) return `${sec}s`
  const min = Math.round(sec / 60)
  if (min < 90) return `${min}m`
  const hr = Math.round(min / 60)
  return `${hr}h`
}

function bypassHelpText(data: BypassChangedData): string {
  const active = data.active.length > 0 ? data.active.join(", ") : "none"
  const temporary = data.temporary.length > 0 ? data.temporary.join(", ") : "none"
  const permanent = data.permanent.length > 0 ? data.permanent.join(", ") : "none"
  // Indices address the session's own removable scopes; permanent config
  // scopes are listed apart because /bypass -c cannot remove them.
  const permanentCustom = data.permanentCustom ?? []
  const sessionCustom = (data.custom ?? []).filter((item) => !permanentCustom.includes(item))
  const customLines = [
    ...sessionCustom.map((item, idx) => `  [${idx}] ${item}`),
    ...permanentCustom.map((item) => `  [permanent] ${item}`),
  ]
  return [
    `Current session: mode=${data.mode ?? "auto"} | active=${active} (temporary: ${temporary}; permanent: ${permanent})`,
    "Active custom scopes:",
    ...(customLines.length > 0 ? customLines : ["  none"]),
    "",
    "Commands:",
    "  /bypass <cat...> [timeout]       Toggle/arm categories (+cat arms, -cat disarms)",
    "  /bypass c <text>                 Add custom scope (alias for /bypass custom <text>)",
    "  /bypass c  |  /bypass -c         Clear all custom scopes",
    "  /bypass -c <index|text>          Remove custom scope at 0-based index or matching <text>",
    "  /bypass all | * | ALL | yolo     Switch to [Bypass mode] (skips all plugin checks)",
    "  /bypass off | 0 | clear          Clear all categories, custom scopes, and Bypass mode",
    "  /bypass help | ? | -h            Show this persistent help dialog",
    "",
    "Categories:",
    "  filesystem (fs), host, privilege, secret, network, remote, indirection, dynamic, sandbox, slow",
    "  Legacy aliases: fs=filesystem, os=host+privilege+indirection, web=network+remote, c=custom",
    "",
    "Timeout:",
    "  Trailing number in seconds sets an absolute deadline (never extended by activity).",
    "  <= 0 (e.g. /bypass fs -1) never expires on its own until /bypass off.",
  ].join("\n")
}

function toastFor(data: BypassChangedData): Toast {
  const active = data.active.length > 0 ? data.active.join(", ") : "none"
  const temporary = data.temporary.length > 0 ? data.temporary.join(", ") : "none"
  // Lease deadlines are absolute (activity never extends them); the payload
  // carries the effective expiry so the toast can state the real deadline.
  const expiry =
    data.expiresAt === null
      ? "never expires until /bypass off"
      : typeof data.expiresAt === "number"
        ? `expires in ${formatDuration(Math.max(0, data.expiresAt - Date.now()))}`
        : "expires on its own schedule"
  // The bypass selection can be capped by an inherited read-only ceiling: the
  // user asked for Bypass, but the session stays [Read only]. The new backend
  // emits reason:"clamped"; a mode-carrying server may instead send
  // mode:"readonly" with the ALL marker still in `active`. Report that
  // honestly FIRST — the "armed"/status copy would wrongly imply protections
  // were relaxed.
  if (data.reason === "clamped" || (data.mode === "readonly" && allIsOff(data.active))) {
    return {
      title: "Bypass mode capped",
      message:
        "Bypass mode was selected, but a read-only limit applies to this session, so it stays [Read only]. /bypass off clears the selection.",
      variant: "warning",
      duration: 8000,
    }
  }
  // Bypass mode (the /bypass all/*/ALL/yolo selection) skips static
  // classification, effects review and the plugin sandbox. In an effective
  // Bypass state the session is writable (a read-only ceiling would have won
  // and produced the capped toast above), so no read-only caveat belongs here.
  const bypassMode = data.mode === "bypass" || (data.mode === undefined && allIsOff(data.active))
  if (bypassMode && (data.reason === "armed" || data.reason === "updated")) {
    return {
      title: "Bypass mode ON",
      message: `Classification, effects review and the plugin sandbox are skipped for this session (${expiry}). /bypass off restores checks.`,
      variant: "error",
      duration: 10000,
    }
  }
  if (data.command === "perm") {
    return {
      title: "Session permissions updated",
      message: `Current mode: ${securityModeLabel(data.mode ?? "auto", data.active, (data.custom?.length ?? 0) > 0)}.`,
      variant: "info",
      duration: 6000,
    }
  }
  switch (data.reason) {
    case "armed":
      return {
        title: "Classifier bypass armed",
        message: `Active: ${active}. Protections relaxed for this session; ${expiry}. Run /bypass for details.`,
        variant: "warning",
        duration: 8000,
      }
    case "updated":
      return {
        title: "Classifier bypass updated",
        message: `Active: ${active} (temporary: ${temporary}; ${expiry}).`,
        variant: "warning",
        duration: 6000,
      }
    case "expired":
      return {
        title: "Classifier bypass expired",
        message: "Normal command-safety checks are active again.",
        variant: "info",
        duration: 8000,
      }
    case "cleared":
      return {
        title: "Classifier bypass cleared",
        message: "Normal command-safety checks are active again.",
        variant: "info",
        duration: 6000,
      }
    default:
      return {
        title: "Classifier bypass status",
        message: `Active: ${active} (temporary: ${temporary}; permanent: ${data.permanent.length > 0 ? data.permanent.join(", ") : "none"}).`,
        variant: "info",
        duration: 6000,
      }
  }
}

const plugin: Plugin.Definition = {
  id: "opencode-v2-security",
  setup(context: Context) {
    const cleanups: Array<() => void> = []
    // Set on teardown before any unsubscribe runs: storage.memory survives a
    // plugin hot reload, so a status reply still in flight for THIS
    // generation must not write after disposal — it would overwrite the
    // next generation's fresher state in the shared store.
    let disposed = false
    const runCleanups = () => {
      disposed = true
      for (const fn of cleanups) fn()
    }

    const client = context.client as Context["client"] & {
      rpc?: (definition: unknown) => {
        events: {
          on: (name: string, handler: (event: { data: unknown; location?: unknown }) => void) => () => void
        }
        status?: (
          input: { sessionID: string },
          options: { location: { directory: string; workspaceID?: string } },
        ) => Promise<BypassStatusData>
      }
    }
    if (!client?.rpc) return () => {}

    const revisions = new StatusRevisions()

    const rpc = client.rpc(BypassRpc)

    // Persistent indicator state: ephemeral store keyed by sessionID (the
    // store survives plugin hot reloads, so entries may predate this setup —
    // lifecycle pulls below re-verify them against the server).
    const memory = context.storage?.memory
    const [indicator, mutateIndicator] = memory
      ? memory("opencode-v2-security.indicator", {
          initial: {} as Record<string, IndicatorState>,
        })
      : [undefined, undefined]
    const writeIndicator =
      mutateIndicator === undefined
        ? undefined
        : (sessionID: string, patch: Partial<IndicatorState>) =>
            mutateIndicator((draft) => {
              // New entries start unsynced: the defaults below are
              // placeholders, not observations — only a full status snapshot
              // or a live event field plus a confirming pull marks synced.
              const current = draft[sessionID] ?? { permission: "rwx", active: [], synced: false }
              const next = { ...current, ...patch }
              // Optional fields are stored only while meaningful: a legacy
              // snapshot (no `mode`) or a cleared event must not leave a stale
              // mode/custom flag behind, and entries stay shape-stable across
              // plugin generations.
              if (!next.mode) delete next.mode
              if (next.custom !== true) delete next.custom
              draft[sessionID] = next
            })

    // The session's own location is required: RPCs without an explicit
    // location go to the service's cwd instance, which may not own this
    // session's bypass lease or permission baseline (the 1.1.1 fix). A host
    // without session data answers undefined — never fall back to the TUI's
    // own location, which could display another instance's state.
    const locationOf = (sessionID: string): Location | undefined => {
      try {
        return context.data.session.get(sessionID)?.location as Location | undefined
      } catch {
        return undefined
      }
    }

    // --- lease-deadline timer (bounded fallback, not a poll) ----------------
    // The `expiresAt` in RPC events/status replies is the earliest live lease
    // deadline for the session's chain. A finite deadline arms a single-shot
    // timer that resubscribes the RPC handlers and pulls a fresh snapshot —
    // covering events the TUI never received (dropped emit, dead
    // subscription, per-subscriber queue overflow without a reconnect).
    // `null`/absent expiresAt means no natural expiry → no timer.
    const canPull = typeof rpc.status === "function"
    // setTimeout clamps beyond ~24.8 days; far-future leases re-arm instead.
    const TIMER_MAX_MS = 2_147_483_000
    // A deadline that already passed (or a pull that fails at the deadline)
    // retries on this spacing, capped — a stale badge is corrected without
    // ever becoming a tight retry loop.
    const DEADLINE_RETRY_MS = 10_000
    const DEADLINE_MAX_RETRIES = 3
    const deadlineTimers = new Map<string, ReturnType<typeof setTimeout>>()
    const deadlineAttempts = new Map<string, number>()

    const clearDeadlineTimer = (sessionID: string) => {
      const timer = deadlineTimers.get(sessionID)
      if (timer !== undefined) clearTimeout(timer)
      deadlineTimers.delete(sessionID)
    }

    const markUnsynced = (sessionID: string) => writeIndicator?.(sessionID, { synced: false })

    // The server RPC event is not location-scoped, so a host with several
    // locations would deliver all of them. The right identity to check is the
    // event's TARGET SESSION's own location — the instance that actually owns
    // the session's leases and permission baseline — never the TUI's default
    // `context.location` (the terminal's cwd), which routinely differs from
    // the opened session's location and once dropped legitimate events.
    // Only a definite workspaceID mismatch filters; a missing workspaceID or
    // a transient session-lookup failure never drops (a late status pull
    // self-corrects either way — a dropped OFF would not).
    const sameWorkspace = (sessionID: string, event: { location?: unknown }) => {
      const emitted = (event.location as { workspaceID?: string } | undefined)?.workspaceID
      if (emitted === undefined) return true
      const session = locationOf(sessionID)?.workspaceID
      if (session === undefined) return true
      return emitted === session
    }

    const armDeadline = (sessionID: string, expiresAt: number | null | undefined) => {
      clearDeadlineTimer(sessionID)
      if (!canPull || typeof expiresAt !== "number" || !Number.isFinite(expiresAt)) return
      const remaining = expiresAt - Date.now()
      if (remaining > 0) {
        deadlineAttempts.delete(sessionID)
        const timer = setTimeout(() => void onDeadline(sessionID, expiresAt), Math.min(remaining, TIMER_MAX_MS))
        ;(timer as { unref?: () => void }).unref?.()
        deadlineTimers.set(sessionID, timer)
        return
      }
      // Deadline already passed: the badge is stale right now — flag it
      // BEFORE the retry cap. A pull that keeps answering with a past
      // deadline (clock skew, stale reply, slow server sweep) must stop
      // requesting after the cap while still admitting "unknown", never
      // leaving the just-applied stale state looking trustworthy.
      markUnsynced(sessionID)
      const attempts = (deadlineAttempts.get(sessionID) ?? 0) + 1
      if (attempts > DEADLINE_MAX_RETRIES) return
      deadlineAttempts.set(sessionID, attempts)
      const timer = setTimeout(() => void onDeadline(sessionID, expiresAt), DEADLINE_RETRY_MS)
      ;(timer as { unref?: () => void }).unref?.()
      deadlineTimers.set(sessionID, timer)
    }

    const onDeadline = async (sessionID: string, expiresAt: number) => {
      deadlineTimers.delete(sessionID)
      if (disposed) return
      if (expiresAt - Date.now() > 0) {
        // Fired early because the deadline overflowed setTimeout's range.
        armDeadline(sessionID, expiresAt)
        return
      }
      markUnsynced(sessionID)
      subscribeRpc()
      const ok = await pullStatus(sessionID)
      if (!disposed && !ok) armDeadline(sessionID, expiresAt)
    }

    // Late attach / session switch / any refresh trigger: pull the full
    // state so the indicator can never go stale. Older hosts without RPC
    // methods degrade to event-only updates. Every failure — including a
    // missing location or a rejected RPC — marks the entry unsynced (the
    // badge then admits "unknown" instead of asserting stale state).
    const pullStatus = async (sessionID: string, location?: Location): Promise<boolean> => {
      // The ticket must span the catch: a pull that fails AFTER a newer
      // pull/event applied is handled state, not a failure — marking it
      // unsynced would knock out the fresher badge, and letting onDeadline
      // retry its stale deadline would cancel the newer lease's timer.
      let ticket: ReturnType<typeof revisions.beginPull> | undefined
      try {
        if (disposed) return false
        if (!canPull) return true
        const target = location ?? locationOf(sessionID)
        if (!target) throw new Error("session location unavailable")
        ticket = revisions.beginPull(sessionID)
        const data = await rpc.status!({ sessionID }, { location: target })
        if (!data || data.sessionID !== sessionID) throw new Error("status reply mismatched")
        // A stale or post-dispose reply writes nothing: a newer event or pull
        // already holds the truth, and a previous generation must not touch
        // the shared store.
        if (disposed || !revisions.mayApply(sessionID, ticket)) return true
        writeIndicator?.(data.sessionID, {
          permission: data.permission,
          active: [...data.active],
          mode: data.mode,
          custom: (data.custom?.length ?? 0) > 0,
          synced: true,
        })
        armDeadline(sessionID, data.expiresAt)
        return true
      } catch {
        if (disposed) return false
        // A synchronous pre-pull failure (no ticket) is the latest attempt;
        // a late rejection whose ticket went stale is not.
        const current = ticket === undefined || revisions.mayApply(sessionID, ticket)
        if (!current) return true
        markUnsynced(sessionID)
        return false
      }
    }
    const pullFamily = (sourceID: string) => {
      let family: readonly string[] = []
      try {
        family = context.data.session.family(sourceID)
      } catch {
        /* hosts without family() simply skip descendant refresh */
      }
      for (const id of sessionsToRefresh(sourceID, family)) void pullStatus(id)
    }

    const showBypassHelp = (data: BypassChangedData) => {
      const title = "/bypass — Command & Category Reference"
      const message = bypassHelpText(data)
      const dialog = (
        context.ui as {
          dialog?: {
            alert?: (options: { title: string; message: string }) => Promise<void>
            set?: (options: { size?: "medium" | "large" | "xlarge"; centered?: boolean }) => void
          }
        }
      )?.dialog
      if (typeof dialog?.alert === "function") {
        void dialog.alert({ title, message })
        dialog.set?.({ size: "large", centered: true })
        return
      }
      context.ui.toast.show({ title, message, variant: "info", duration: 15000 })
    }

    // rpc.events.on subscriptions finish silently when the shared event
    // stream restarts, so both handlers live behind subscribeRpc() which can
    // re-register them; a generation stamp keeps a not-yet-collected stale
    // handler from double-processing during the swap.
    const rpcStops: Array<() => void> = []
    let rpcGeneration = 0
    const subscribeRpc = () => {
      // A teardown-racing event must not create subscriptions that outlive
      // the generation — runCleanups already drained rpcStops.
      if (disposed) return
      for (const stop of rpcStops.splice(0)) {
        try {
          stop()
        } catch {
          /* already finished */
        }
      }
      const generation = ++rpcGeneration
      const live = () => generation === rpcGeneration
      try {
        rpcStops.push(
          rpc.events.on("changed", (event) => {
            try {
              const data = event.data as BypassChangedData
              if (!live() || typeof data?.sessionID !== "string") return
              if (!sameWorkspace(data.sessionID, event)) return
              revisions.markEvent(data.sessionID)
              // Without a status method the host is event-only: live events
              // are the only authority, so they certify the badge directly.
              writeIndicator?.(data.sessionID, {
                active: [...data.active],
                // `mode`/`custom` are optional on the wire: passing them here
                // (even as undefined/false) clears a stale prior value so the
                // render either takes the fresh mode or derives it.
                mode: data.mode,
                custom: (data.custom?.length ?? 0) > 0,
                ...(canPull ? {} : { synced: true }),
              })
              // The event carries the lease deadline (finite | null | absent)
              // — arm or clear the fallback timer from it.
              armDeadline(data.sessionID, data.expiresAt)
              // A partial event cannot certify a badge that lost sync;
              // converge it with a snapshot pull.
              if (canPull && indicator && indicator[data.sessionID]?.synced !== true) {
                void pullStatus(data.sessionID)
              }
              // Descendants inherit the change but get no event of their own.
              pullFamily(data.sessionID)
              // Background changes (including expiry) update the badge only.
              // A reason such as "updated" does not identify a user command.
              if (data.command !== "bypass" && data.command !== "perm") return
              if (data.reason === "help") {
                showBypassHelp(data)
                return
              }
              context.ui.toast.show(toastFor(data))
            } catch (error) {
              console.error("[opencode-v2-security] bypass toast failed", error)
            }
          }),
        )
        rpcStops.push(
          rpc.events.on("permission", (event) => {
            // A throwing handler rejects the event pump's async loop and
            // silently kills the subscription — keep the body fault-free.
            try {
              const data = event.data as Partial<BypassPermissionData>
              if (!live() || typeof data?.sessionID !== "string") return
              if (!sameWorkspace(data.sessionID, event)) return
              revisions.markEvent(data.sessionID)
              if (typeof data.permission === "string") {
                writeIndicator?.(data.sessionID, {
                  permission: data.permission,
                  // A permission transition may also change the mode (e.g. a
                  // read-only ceiling overriding an armed bypass); clear a
                  // stale value when this server does not send one.
                  mode: data.mode,
                  ...(canPull ? {} : { synced: true }),
                })
              }
              if (
                canPull &&
                indicator &&
                (indicator[data.sessionID]?.synced !== true || data.reason === "updated" || data.reason === "spawned")
              ) {
                void pullStatus(data.sessionID)
              }
              pullFamily(data.sessionID)
            } catch (error) {
              console.error("[opencode-v2-security] permission indicator update failed", error)
            }
          }),
        )
      } catch (error) {
        console.error("[opencode-v2-security] bypass notification setup failed", error)
      }
    }
    subscribeRpc()

    // Refresh triggers on the host-managed event bus (`data.on` survives the
    // reconnects that kill the RPC subscriptions above). Each subscription is
    // isolated: a host that rejects an unknown event type must not take down
    // the rest of the plugin.
    const on = context.data?.on?.bind(context.data)
    const listen = (type: string, handler: (event: SessionLifecycleEvent) => void) => {
      if (!on) return
      try {
        cleanups.push(on(type as never, handler))
      } catch (error) {
        console.error(`[opencode-v2-security] data.on(${type}) failed`, error)
      }
    }
    // (Re)connect: the old event stream is gone — every RPC subscription was
    // silently finished and any events published meanwhile are lost.
    // Re-subscribe and re-pull every session we already track.
    listen("server.connected", () => {
      subscribeRpc()
      if (!indicator || !writeIndicator || !canPull) return
      // Events published while the stream was down are lost: every tracked
      // entry is suspect until its snapshot lands. (Event-only hosts keep
      // trusting events — there is no snapshot to recover with.)
      for (const sessionID of Object.keys(indicator)) {
        writeIndicator(sessionID, { synced: false })
        void pullStatus(sessionID)
      }
    })
    // A completed compaction is a natural desync point for the visible
    // badge; re-pull the session's authoritative state. Handlers guard the
    // payload: a throw here would propagate into the host's event dispatch.
    // Lifecycle events also re-subscribe the RPC handlers opportunistically:
    // a subscription can die WITHOUT a connection restart (e.g. the shared
    // stream's per-subscriber queue overflow finishes only our iterator while
    // the host's subscriber keeps the connection alive — no server.connected
    // fires in that case), so these events double as revival points.
    listen("session.compaction.ended", (event) => {
      subscribeRpc()
      const sessionID = event.data?.sessionID
      if (typeof sessionID === "string") void pullStatus(sessionID)
    })
    // New sessions inherit the parent's bypass lease and permission ceiling,
    // so a child may start out restricted before the user ever opens it.
    const pullNewSession = (sessionID: string | undefined, location: Location | undefined) => {
      if (typeof sessionID === "string") void pullStatus(sessionID, location ?? locationOf(sessionID))
    }
    listen("session.created", (event) => {
      subscribeRpc()
      pullNewSession(event.data?.sessionID, event.data?.location)
    })
    listen("session.forked", (event) => {
      subscribeRpc()
      pullNewSession(event.data?.sessionID, event.location)
    })
    // The session moved to another location — pull from the new instance.
    listen("session.moved", (event) => {
      subscribeRpc()
      pullNewSession(event.data?.sessionID, event.data?.location)
    })
    listen("session.deleted", (event) => {
      const sessionID = event.data?.sessionID
      if (typeof sessionID !== "string") return
      clearDeadlineTimer(sessionID)
      deadlineAttempts.delete(sessionID)
      revisions.drop(sessionID)
      mutateIndicator?.((draft) => {
        delete draft[sessionID]
      })
    })

    // Persistent indicator slot right above the composer.
    if (indicator && context.ui?.slot) {
      try {
        cleanups.push(
          context.ui.slot({
            append: "session.composer.top",
            render: (input: { sessionID: string }) => {
              // The host keeps session info and the slot input reactive. Pull
              // on every mount: without the session's authoritative location
              // pullStatus records an unsynced entry instead of sending to a
              // possibly different instance, and the effect re-runs once the
              // location arrives. A skipped pull would leave no entry at all,
              // hiding the badge until the first permission change.
              createEffect(() => {
                void pullStatus(input.sessionID)
              })
              return (
                <Show when={indicator[input.sessionID]}>
                  {(state) => (
                    <box flexDirection="row" paddingX={1}>
                      <For each={segmentsFor(state(), context.theme as unknown as IndicatorTheme)}>
                        {(segment) => <text fg={segment.fg}>{segment.text}</text>}
                      </For>
                    </box>
                  )}
                </Show>
              )
            },
          }),
        )
      } catch (error) {
        console.error("[opencode-v2-security] indicator slot failed", error)
      }
    }

    cleanups.push(() => {
      rpcGeneration++
      for (const timer of deadlineTimers.values()) clearTimeout(timer)
      deadlineTimers.clear()
      deadlineAttempts.clear()
      for (const stop of rpcStops.splice(0)) {
        try {
          stop()
        } catch {
          /* already finished */
        }
      }
    })

    return runCleanups
  },
}

export default plugin
