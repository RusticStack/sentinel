import NextLink from "next/link";
import type { ComponentProps } from "react";

/**
 * A link that fetches its page when it is followed. Next would fetch every link it sees, and here each of those is
 * several reads of the controller for a page that is mostly not opened.
 */
export const Link = (props: ComponentProps<typeof NextLink>) => <NextLink {...props} prefetch={false} />;
