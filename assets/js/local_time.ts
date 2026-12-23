import type {Hook} from "phoenix_live_view"

const date = new Intl.DateTimeFormat("en-GB", {day: "numeric", month: "short", year: "numeric"})
const relative = new Intl.RelativeTimeFormat("en", {numeric: "auto"})
const clock = new Intl.DateTimeFormat("en-GB", {hour: "2-digit", minute: "2-digit"})

// Counts calendar days in the time zone of the browser, so "today" is the reader's today.
function daysFromNow(time: Date): number {
  const day = (t: Date) => Date.UTC(t.getFullYear(), t.getMonth(), t.getDate()) / 86_400_000
  return day(time) - day(new Date())
}

function formatRelative(time: Date): string {
  const days = daysFromNow(time)
  if (Math.abs(days) < 14) return relative.format(days, "day")
  if (Math.abs(days) < 60) return relative.format(Math.trunc(days / 7), "week")
  return relative.format(Math.trunc(days / 30), "month")
}

function formatAgo(time: Date): string {
  const minutes = Math.round((time.getTime() - Date.now()) / 60_000)
  if (minutes > -1) return "just now"
  if (minutes > -60) return relative.format(minutes, "minute")
  if (minutes > -1_440) return relative.format(Math.trunc(minutes / 60), "hour")
  return formatRelative(time)
}

const formats: Record<string, (time: Date) => string> = {
  date: time => date.format(time),
  relative: formatRelative,
  ago: formatAgo,
  time: time => clock.format(time),
}

function show(el: HTMLTimeElement) {
  const time = new Date(el.dateTime)
  el.textContent = formats[el.dataset.format!](time)
  el.title = time.toLocaleString()
}

export const LocalTime: Hook<object, HTMLTimeElement> = {
  mounted() { show(this.el) },
  updated() { show(this.el) },
}
