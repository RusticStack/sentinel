import type { Metadata } from "next";
import { AddFrame } from "@/features/organization/add-frame";
import { GitRepository } from "@/features/organization/git-repository";
import { standing } from "@/server/organizations";

export const metadata: Metadata = { title: "Add a repository" };

export default async function AddGitRepositoryPage({ params }: PageProps<"/organizations/[slug]/add-repositories/git">) {
  const { slug } = await params;
  const { platform } = await standing(slug);
  return (
    <AddFrame slug={slug} git>
      <GitRepository slug={slug} platform={platform} />
    </AddFrame>
  );
}
