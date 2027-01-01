// Copying a value to the clipboard for the copy buttons of the web
// applications (for example the enrollment CA pin, FR-CON-02).

/** The part of the Clipboard API that copyText uses. */
export interface ClipboardWriter {
  writeText(text: string): Promise<void>;
}

/**
 * Writes text to the clipboard and resolves to whether that worked. Without
 * a clipboard (no secure context, or the permission was refused) it resolves
 * to false, so the caller can tell the user to copy the text by hand.
 */
export async function copyText(text: string, clipboard: ClipboardWriter | undefined = defaultClipboard()): Promise<boolean> {
  if (!clipboard) return false;
  try {
    await clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function defaultClipboard(): ClipboardWriter | undefined {
  return typeof navigator !== "undefined" && navigator.clipboard ? navigator.clipboard : undefined;
}
