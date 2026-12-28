import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { ReasonKeeper } from "@/features/organization/reason";
import { standing } from "@/server/organizations";

type Slug = { params: Promise<{ slug: string }> };

export async function generateMetadata({ params }: Slug): Promise<Metadata> {
  const { slug } = await params;
  return { title: { default: slug, template: `%s · ${slug} | Sentinel` } };
}

export default async function OrganizationLayout({ children, params }: LayoutProps<"/organizations/[slug]">) {
  const { slug } = await params;
  if (!/^[a-z0-9-]{1,63}$/.test(slug)) notFound();
  const { outside } = await standing(slug);
  return (
    <ReasonKeeper key={slug} slug={slug} needed={outside}>
      {children}
    </ReasonKeeper>
  );
}
