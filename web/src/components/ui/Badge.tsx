import { forwardRef, type HTMLAttributes } from "react";
import { cn } from "../../lib/cn";

export const Badge = forwardRef<HTMLSpanElement, HTMLAttributes<HTMLSpanElement>>(function Badge(
  { className, ...rest },
  ref,
) {
  return (
    <span
      ref={ref}
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[0.6875rem] font-semibold leading-4 [&>svg]:shrink-0",
        className,
      )}
      {...rest}
    />
  );
});
