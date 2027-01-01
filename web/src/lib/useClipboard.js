import { onBeforeUnmount, ref, watch } from 'vue';

// Keep feedback local to the displayed result. Clipboard writes can finish
// out of order, even after the user changes the input or leaves a tool.
export function useClipboard(source) {
  const copied = ref(null);
  const copyError = ref('');
  let attempt = 0;
  let timer;

  function reset() {
    attempt++;
    clearTimeout(timer);
    copied.value = null;
    copyError.value = '';
  }
  watch(source, reset);
  onBeforeUnmount(reset);

  async function copy(text, id = true) {
    reset();
    const current = attempt;
    try {
      await navigator.clipboard.writeText(text);
      if (current !== attempt) return;
      copied.value = id;
      timer = setTimeout(reset, 1400);
    } catch {
      if (current === attempt) {
        copyError.value = 'Clipboard unavailable. Select the text to copy it manually.';
      }
    }
  }

  return { copied, copyError, copy };
}
