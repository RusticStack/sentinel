import { type ComponentProps, type ComponentType, useEffect, useState } from "react";

/**
 * A component whose script is fetched when it is first drawn: a dialog, a menu. Until the script is there it is nothing.
 * React's `lazy` is for what the server draws as well: in the browser it shows a fallback first, even an empty one and
 * even for a script that was fetched before, and React holds back whatever replaces a fallback for 300 ms.
 */
// `any`, as `lazy` has it: a component is not one of `unknown` properties.
export function later<C extends ComponentType<any>>(load: () => Promise<{ default: C }>): ComponentType<ComponentProps<C>> {
  let There: ComponentType<ComponentProps<C>> | null = null;
  return function Later(props: ComponentProps<C>) {
    const [, come] = useState(There !== null);
    useEffect(() => {
      if (There) return;
      let gone = false;
      load().then(
        (module) => {
          There = module.default;
          if (!gone) come(true);
        },
        // For the error page, as `lazy` does it.
        (error) =>
          gone ||
          come(() => {
            throw error;
          }),
      );
      return () => {
        gone = true;
      };
    }, []);
    return There ? <There {...props} /> : null;
  };
}
