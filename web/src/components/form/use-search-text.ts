import { useEffect, useRef } from "react";

/**
 * The field of a search whose text `q` is in the address. It keeps what was typed since the search went off: only a text
 * that came from elsewhere, such as the way back or a link, is put into it, and `onPut` says so. The field needs a form,
 * and to stay the same element from one answer to the next: neither it nor what is around it may have a key of the answer.
 */
export function useSearchText(q: string, onPut?: () => void) {
  const input = useRef<HTMLInputElement>(null);
  const shown = useRef(q.trim());
  /** Sent from this field, and not answered yet. */
  const asked = useRef<string[]>([]);
  useEffect(() => {
    const form = input.current!.form!;
    const ask = () => {
      const text = input.current!.value.trim();
      if (text !== shown.current) asked.current.push(text);
    };
    form.addEventListener("submit", ask);
    return () => form.removeEventListener("submit", ask);
  }, []);
  useEffect(() => {
    if (q.trim() === shown.current) return;
    shown.current = q.trim();
    const own = asked.current.lastIndexOf(shown.current);
    asked.current = own < 0 ? [] : asked.current.slice(own + 1);
    if (own >= 0) return;
    input.current!.value = q;
    onPut?.();
  }, [q]);
  return input;
}
