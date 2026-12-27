import type { Metadata } from "next";
import { Created } from "@/features/github-app/created";

export const metadata: Metadata = { title: "GitHub App" };

export default function GithubAppCreatedPage() {
  return (
    <div className="mx-auto max-w-xl px-4 py-16">
      <Created />
    </div>
  );
}
