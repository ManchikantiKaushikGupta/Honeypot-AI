"use client";

import * as React from "react";
import { Button as ButtonPrimitive } from "@base-ui/react/button";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "cn";
import {
  useLiquidGlass,
  type LiquidGlassMaterial,
  type LiquidGlassSurface,
} from "@/components/ui/liquid-glass-button";

const buttonVariants = cva(
  "group/button inline-flex shrink-0 items-center justify-center rounded-lg border border-transparent bg-clip-padding text-sm font-medium whitespace-nowrap transition-all outline-none select-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 active:not-aria-[haspopup]:translate-y-px disabled:pointer-events-none disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground hover:bg-primary/90",
        outline:
          "border-border bg-background hover:bg-muted hover:text-foreground aria-expanded:bg-muted aria-expanded:text-foreground dark:border-input dark:bg-input/30 dark:hover:bg-input/50",
        secondary:
          "bg-secondary text-secondary-foreground hover:bg-secondary/80 aria-expanded:bg-secondary aria-expanded:text-secondary-foreground",
        ghost:
          "hover:bg-muted hover:text-foreground aria-expanded:bg-muted aria-expanded:text-foreground dark:hover:bg-muted/50",
        destructive:
          "bg-destructive/10 text-destructive hover:bg-destructive/20 focus-visible:border-destructive/40 focus-visible:ring-destructive/20 dark:bg-destructive/20 dark:hover:bg-destructive/30 dark:focus-visible:ring-destructive/40",
        link: "text-primary underline-offset-4 hover:underline",
      },
      size: {
        default:
          "h-8 gap-1.5 px-2.5 has-data-[icon=inline-end]:pr-2 has-data-[icon=inline-start]:pl-2",
        xs: "h-6 gap-1 rounded-[min(var(--radius-md),10px)] px-2 text-xs in-data-[slot=button-group]:rounded-lg has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 [&_svg:not([class*='size-'])]:size-3",
        sm: "h-7 gap-1 rounded-[min(var(--radius-md),12px)] px-2.5 text-[0.8rem] in-data-[slot=button-group]:rounded-lg has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 [&_svg:not([class*='size-'])]:size-3.5",
        lg: "h-9 gap-1.5 px-2.5 has-data-[icon=inline-end]:pr-2 has-data-[icon=inline-start]:pl-2",
        icon: "size-8",
        "icon-xs":
          "size-6 rounded-[min(var(--radius-md),10px)] in-data-[slot=button-group]:rounded-lg [&_svg:not([class*='size-'])]:size-3",
        "icon-sm":
          "size-7 rounded-[min(var(--radius-md),12px)] in-data-[slot=button-group]:rounded-lg",
        "icon-lg": "size-9",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
);

const glassOuterSizeVariants = cva(
  "group/button ml-optical-button inline-flex shrink-0 items-stretch justify-center rounded-lg text-sm font-medium whitespace-nowrap outline-none select-none focus-visible:ring-3 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-45 aria-invalid:ring-3 aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      size: {
        default: "h-8",
        xs: "h-6 rounded-[min(var(--radius-md),10px)] text-xs in-data-[slot=button-group]:rounded-lg [&_svg:not([class*='size-'])]:size-3",
        sm: "h-7 rounded-[min(var(--radius-md),12px)] text-[0.8rem] in-data-[slot=button-group]:rounded-lg [&_svg:not([class*='size-'])]:size-3.5",
        lg: "h-9",
        icon: "size-8",
        "icon-xs":
          "size-6 rounded-[min(var(--radius-md),10px)] in-data-[slot=button-group]:rounded-lg [&_svg:not([class*='size-'])]:size-3",
        "icon-sm":
          "size-7 rounded-[min(var(--radius-md),12px)] in-data-[slot=button-group]:rounded-lg",
        "icon-lg": "size-9",
      },
    },
    defaultVariants: {
      size: "default",
    },
  }
);

const glassFaceSizeVariants = cva("ml-optical-face", {
  variants: {
    size: {
      default:
        "gap-1.5 px-3 has-data-[icon=inline-end]:pr-2.5 has-data-[icon=inline-start]:pl-2.5",
      xs: "gap-1 px-2 has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5",
      sm: "gap-1 px-2.5 has-data-[icon=inline-end]:pr-2 has-data-[icon=inline-start]:pl-2",
      lg: "gap-1.5 px-3.5 has-data-[icon=inline-end]:pr-3 has-data-[icon=inline-start]:pl-3",
      icon: "p-0",
      "icon-xs": "p-0",
      "icon-sm": "p-0",
      "icon-lg": "p-0",
    },
  },
  defaultVariants: {
    size: "default",
  },
});

const FACE_TOKEN_RE =
  /^(?:[a-z0-9-]+:)*(?:p|px|py|pt|pr|pb|pl|gap|gap-x|gap-y|justify|items)-/;

function splitGlassClasses(className?: string): {
  outer: string;
  face: string;
} {
  if (!className) return { outer: "", face: "" };
  const outer: string[] = [];
  const face: string[] = [];
  for (const token of className.trim().split(/\s+/)) {
    if (!token) continue;
    if (FACE_TOKEN_RE.test(token)) {
      face.push(token);
    } else {
      outer.push(token);
    }
  }
  return { outer: outer.join(" "), face: face.join(" ") };
}

function mergeRefs<T>(
  ...refs: Array<React.Ref<T> | undefined>
): React.RefCallback<T> {
  return (node) => {
    for (const ref of refs) {
      if (!ref) continue;
      if (typeof ref === "function") ref(node);
      else (ref as React.MutableRefObject<T | null>).current = node;
    }
  };
}

export interface ButtonProps
  extends ButtonPrimitive.Props,
    VariantProps<typeof buttonVariants> {
  /** Override glass optical material (clear | frosted | tinted | solid) */
  glassMaterial?: LiquidGlassMaterial;
  /** Override glass surface mode (auto | light | dark) */
  glassSurface?: LiquidGlassSurface;
  /** Override bevel shoulder depth in px (3–12) */
  glassShoulder?: number;
  /** Override optical blur in px */
  glassBlur?: number;
  /** Override refraction percentage (0–100) */
  glassRefraction?: number;
  /** Disable liquid-glass optical styling on this instance */
  plain?: boolean;
}

function LiquidGlassButtonImpl({
  ref,
  className,
  variant = "default",
  size = "default",
  nativeButton,
  children,
  glassMaterial,
  glassSurface = "auto",
  glassShoulder,
  glassBlur,
  glassRefraction,
  disabled,
  onPointerEnter,
  onPointerMove,
  onPointerLeave,
  onPointerCancel,
  onPointerDown,
  onPointerUp,
  onKeyDown,
  onKeyUp,
  onBlur,
  ...props
}: ButtonProps & { ref?: React.Ref<HTMLButtonElement> }) {
  const resolvedMaterial: LiquidGlassMaterial =
    glassMaterial ??
    (variant === "default"
      ? "solid"
      : variant === "secondary"
        ? "frosted"
        : variant === "destructive"
          ? "tinted"
          : "clear");

  const glass = useLiquidGlass({
    material: resolvedMaterial,
    surface: glassSurface,
    shoulder: glassShoulder,
    blur: glassBlur ?? 2.5,
    refraction: glassRefraction ?? 65,
    lightFollow: 75,
    interactive: true,
    disabled: Boolean(disabled),
  });

  const { outer, face } = splitGlassClasses(className as string | undefined);
  const effectiveSurface = glass.resolvedDark ? "dark" : "light";

  const toneClass =
    variant === "default"
      ? "ml-optical-tone-primary text-primary-foreground"
      : variant === "destructive"
        ? "ml-optical-tone-destructive text-destructive"
        : variant === "secondary"
          ? "ml-optical-tone-secondary text-secondary-foreground"
          : "ml-optical-tone-clear text-foreground";

  return (
    <ButtonPrimitive
      ref={mergeRefs(
        ref as React.Ref<HTMLElement> | undefined,
        glass.refs.rootRef
      )}
      data-slot="button"
      data-variant={variant}
      data-material={resolvedMaterial}
      data-surface={effectiveSurface}
      data-disabled={Boolean(disabled) || undefined}
      disabled={disabled}
      nativeButton={nativeButton ?? (props.render ? false : undefined)}
      className={cn(glassOuterSizeVariants({ size }), toneClass, outer)}
      onPointerEnter={(e) => {
        glass.handlers.onPointerEnter(e);
        onPointerEnter?.(e);
      }}
      onPointerMove={(e) => {
        glass.handlers.onPointerMove(e);
        onPointerMove?.(e);
      }}
      onPointerLeave={(e) => {
        glass.handlers.onPointerLeave();
        onPointerLeave?.(e);
      }}
      onPointerCancel={(e) => {
        glass.handlers.onPointerCancel();
        onPointerCancel?.(e);
      }}
      onPointerDown={(e) => {
        glass.handlers.onPointerDown(e);
        onPointerDown?.(e);
      }}
      onPointerUp={(e) => {
        glass.handlers.onPointerUp();
        onPointerUp?.(e);
      }}
      onKeyDown={(e) => {
        glass.handlers.onKeyDown(e);
        onKeyDown?.(e);
      }}
      onKeyUp={(e) => {
        glass.handlers.onKeyUp();
        onKeyUp?.(e);
      }}
      onBlur={(e) => {
        glass.handlers.onBlur();
        onBlur?.(e);
      }}
      {...props}
    >
      {glass.useSvgRefraction && glass.maps && (
        <svg
          aria-hidden="true"
          focusable="false"
          width="0"
          height="0"
          className="pointer-events-none absolute"
        >
          <defs>
            <filter
              id={glass.filterId}
              x="0"
              y="0"
              width={glass.maps.width}
              height={glass.maps.height}
              filterUnits="userSpaceOnUse"
              colorInterpolationFilters="sRGB"
            >
              <feImage
                href={glass.maps.displacement}
                x="0"
                y="0"
                width={glass.maps.width}
                height={glass.maps.height}
                preserveAspectRatio="none"
                result="map"
              />
              <feDisplacementMap
                in="SourceGraphic"
                in2="map"
                scale={glass.displacementScale}
                xChannelSelector="R"
                yChannelSelector="G"
              />
            </filter>
          </defs>
        </svg>
      )}

      <span
        ref={glass.refs.faceRef}
        className={cn(glassFaceSizeVariants({ size }), face)}
      >
        <span ref={glass.refs.bodyRef} className="ml-optical-body" aria-hidden="true">
          <span ref={glass.refs.surfaceRef} className="ml-optical-surface">
            <span ref={glass.refs.tintRef} className="ml-optical-tint" />
            <span ref={glass.refs.shoulderRef} className="ml-optical-shoulder" />
            {glass.maps && (
              // eslint-disable-next-line @next/next/no-img-element
              <img
                className="ml-optical-normal"
                src={glass.maps.highlight}
                alt=""
                draggable={false}
              />
            )}
            <span
              ref={glass.refs.reflectionRef}
              className="ml-optical-reflection"
            />
            <span ref={glass.refs.causticRef} className="ml-optical-caustic" />
            <span
              ref={glass.refs.pointerLightRef}
              className="ml-optical-pointer-light"
            />
          </span>

          <span ref={glass.refs.rimRef} className="ml-optical-rim" />
          <span
            ref={glass.refs.edgeLightRef}
            className="ml-optical-rim ml-optical-edge-light"
          />
          <span
            ref={glass.refs.counterLightRef}
            className="ml-optical-rim ml-optical-counter-light"
          />
          <span className="ml-optical-bottom" />
        </span>

        <span className="ml-optical-content">{children}</span>
      </span>
    </ButtonPrimitive>
  );
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  {
    className,
    variant = "default",
    size = "default",
    nativeButton,
    plain = false,
    glassMaterial,
    glassSurface,
    glassShoulder,
    glassBlur,
    glassRefraction,
    ...props
  },
  ref
) {
  const useGlass =
    !plain &&
    (variant === "default" ||
      variant === "outline" ||
      variant === "secondary" ||
      variant === "destructive");

  if (!useGlass) {
    return (
      <ButtonPrimitive
        ref={ref}
        data-slot="button"
        nativeButton={nativeButton ?? (props.render ? false : undefined)}
        className={cn(buttonVariants({ variant, size, className }))}
        {...props}
      />
    );
  }

  return (
    <LiquidGlassButtonImpl
      ref={ref}
      className={className}
      variant={variant}
      size={size}
      nativeButton={nativeButton}
      glassMaterial={glassMaterial}
      glassSurface={glassSurface}
      glassShoulder={glassShoulder}
      glassBlur={glassBlur}
      glassRefraction={glassRefraction}
      {...props}
    />
  );
});

export { Button, buttonVariants };
