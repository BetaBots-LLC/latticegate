// The one piece of behaviour outside React: every copy button of the site,
// in static and hydrated markup alike, through one delegated listener. The
// result is announced in the page's polite live region (#announcer).

const announce = (message: string) => {
  const region = document.getElementById("announcer");
  if (!region) return;
  region.textContent = "";
  // A new text node after clearing makes screen readers repeat a repeated message.
  window.setTimeout(() => {
    region.textContent = message;
  }, 50);
};

const textFor = (button: HTMLElement) => {
  const explicit = button.dataset.copy;
  if (explicit !== undefined && explicit !== "") return explicit;
  return button.closest("figure")?.querySelector("pre code")?.textContent ?? "";
};

const showState = (button: HTMLElement, state: "copied" | "failed") => {
  const label = button.querySelector<HTMLElement>("[data-copy-label]");
  if (state === "copied") button.dataset.copied = "";
  if (label) label.textContent = state === "copied" ? "Copied" : "Select and copy";
  window.setTimeout(() => {
    delete button.dataset.copied;
    if (label) label.textContent = "Copy";
  }, 2000);
};

const onClick = async (event: MouseEvent) => {
  const target = event.target instanceof Element ? event.target.closest<HTMLElement>("[data-copy-button]") : null;
  if (!target) return;
  try {
    await navigator.clipboard.writeText(textFor(target));
    showState(target, "copied");
    announce("Copied to the clipboard.");
  } catch {
    showState(target, "failed");
    announce("Could not copy. Select the text and copy it with your keyboard.");
  }
};

export const installEnhancements = () => {
  // Copy buttons are hidden by CSS until this attribute is present.
  document.documentElement.dataset.enhanced = "";
  document.addEventListener("click", (event) => {
    onClick(event).catch(() => announce("Could not copy."));
  });
};
