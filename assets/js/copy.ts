import type {Hook} from "phoenix_live_view"

// Browsers only offer the clipboard over HTTPS, and many installations run on plain HTTP.
function copyWithSelection(text: string): boolean {
  const area = document.createElement("textarea")
  area.value = text
  document.body.append(area)
  area.select()
  const copied = document.execCommand("copy")
  area.remove()
  return copied
}

async function copy(text: string): Promise<boolean> {
  if (!navigator.clipboard) return copyWithSelection(text)
  return navigator.clipboard.writeText(text).then(() => true, () => copyWithSelection(text))
}

export const Copy: Hook<object, HTMLElement> = {
  mounted() {
    const label = this.el.textContent
    this.el.addEventListener("click", async () => {
      this.el.textContent = (await copy(this.el.dataset.copy!)) ? "Copied" : "Copy failed"
      setTimeout(() => { this.el.textContent = label }, 2_000)
    })
  },
}
