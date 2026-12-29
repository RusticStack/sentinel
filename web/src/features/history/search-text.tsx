"use client";
import { useSearchText } from "@/components/form/use-search-text";
import { Input } from "@/components/ui/input";

export const SearchText = ({ q }: { q: string }) => (
  <Input ref={useSearchText(q)} name="q" type="search" aria-label="Text" placeholder="Text, exactly as it was printed" required defaultValue={q} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={256} className="flex-1! min-w-48 max-w-96 font-mono" />
);
