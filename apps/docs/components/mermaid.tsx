'use client';

import { useTheme } from 'next-themes';
import { useEffect, useId, useState } from 'react';

interface MermaidProps {
  chart: string;
  /** Short description announced to screen readers. */
  title?: string;
  caption?: string;
}

const palette = {
  light: {
    background: '#ffffff',
    primaryColor: '#f3f6f8',
    primaryTextColor: '#11161d',
    primaryBorderColor: '#c9d1da',
    lineColor: '#7b8794',
    secondaryColor: '#e8f7f0',
    tertiaryColor: '#f7f9fa',
    noteBkgColor: '#fdf6e3',
    noteBorderColor: '#e7c36a',
    actorBkg: '#f3f6f8',
    actorBorder: '#c9d1da',
    signalColor: '#3c4652',
    signalTextColor: '#11161d',
    labelBoxBkgColor: '#e8f7f0',
    activationBkgColor: '#e8f7f0',
    activationBorderColor: '#0f7a5c',
    clusterBkg: '#f7f9fa',
    clusterBorder: '#d5dce3',
  },
  dark: {
    background: '#0b0d11',
    primaryColor: '#12161c',
    primaryTextColor: '#e5e9ee',
    primaryBorderColor: '#2a313b',
    lineColor: '#6b7684',
    secondaryColor: '#0f2a20',
    tertiaryColor: '#0e1116',
    noteBkgColor: '#2a2414',
    noteBorderColor: '#8a7230',
    actorBkg: '#12161c',
    actorBorder: '#2a313b',
    signalColor: '#a7b1bd',
    signalTextColor: '#e5e9ee',
    labelBoxBkgColor: '#0f2a20',
    activationBkgColor: '#0f2a20',
    activationBorderColor: '#47d39a',
    clusterBkg: '#0e1116',
    clusterBorder: '#252b34',
  },
};

/**
 * Sizes a rendered SVG so it is never wider than it was drawn, shrinks to fit
 * the column, but stops shrinking at 75% so text stays legible. Beyond that,
 * the figure scrolls horizontally.
 */
function fitWidth(svg: string): string {
  const viewBox = /viewBox="[-\d.]+ [-\d.]+ ([\d.]+) [\d.]+"/.exec(svg);
  const natural = viewBox ? Number(viewBox[1]) : 0;
  if (!natural) return svg;
  const width = `width:min(${natural}px, max(100%, ${Math.round(natural * 0.75)}px));max-width:none;height:auto;`;
  return svg.replace(/<svg([^>]*?)\sstyle="[^"]*"/, '<svg$1').replace(/<svg/, `<svg style="${width}"`).replace(/(<svg[^>]*?)\swidth="[^"]*"/, '$1');
}

/**
 * Renders a Mermaid diagram on the client and re-renders it when the theme
 * changes. The source stays in the page, so the diagram is still readable
 * as text if scripts are disabled.
 */
export function Mermaid({ chart, title, caption }: MermaidProps) {
  const id = useId().replace(/[^a-zA-Z0-9]/g, '');
  const { resolvedTheme } = useTheme();
  const [svg, setSvg] = useState<string>();
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const mode = resolvedTheme === 'dark' ? 'dark' : 'light';
    void (async () => {
      try {
        const { default: mermaid } = await import('mermaid');
        mermaid.initialize({
          startOnLoad: false,
          securityLevel: 'strict',
          theme: 'base',
          fontFamily: 'var(--font-geist-sans), ui-sans-serif, system-ui',
          themeVariables: { ...palette[mode], fontSize: '14px' },
          flowchart: { curve: 'basis', padding: 12, htmlLabels: true, useMaxWidth: false },
          state: { useMaxWidth: false },
          er: { useMaxWidth: false },
          sequence: { mirrorActors: false, actorMargin: 40, messageMargin: 30, useMaxWidth: false, messageFontSize: 13, actorFontSize: 13, noteFontSize: 13, wrap: true, width: 130 },
        });
        const { svg: rendered } = await mermaid.render(`m${id}${mode}`, chart.trim());
        if (!cancelled) {
          setSvg(fitWidth(rendered));
          setFailed(false);
        }
      } catch {
        if (!cancelled) setFailed(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [chart, id, resolvedTheme]);

  return (
    <figure className="not-prose my-6">
      <div
        role="img"
        aria-label={title ?? caption ?? 'Diagram'}
        className="mermaid-figure flex min-h-24 overflow-x-auto rounded-xl border bg-fd-card p-4"
      >
        {svg ? (
          <div className="w-full [&>svg]:mx-auto [&>svg]:block" dangerouslySetInnerHTML={{ __html: svg }} />
        ) : failed ? (
          <pre className="w-full overflow-x-auto text-xs text-fd-muted-foreground">{chart.trim()}</pre>
        ) : (
          <span className="m-auto text-xs text-fd-muted-foreground">Rendering diagram…</span>
        )}
      </div>
      {caption ? (
        <figcaption className="mt-2 text-center text-xs text-fd-muted-foreground">{caption}</figcaption>
      ) : null}
    </figure>
  );
}
