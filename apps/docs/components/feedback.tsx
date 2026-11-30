'use client';

import { useState } from 'react';
import { ExternalLink, ThumbsDown, ThumbsUp } from 'lucide-react';
import { cn } from '@/lib/cn';

interface FeedbackProps {
  title: string;
  url: string;
  repoUrl: string;
}

/**
 * Page feedback without a tracking backend. The reader picks a rating and
 * optionally writes a note, then opens a prefilled GitHub issue. Nothing is
 * sent anywhere until they submit that issue themselves.
 */
export function Feedback({ title, url, repoUrl }: FeedbackProps) {
  const [rating, setRating] = useState<'helpful' | 'not helpful'>();
  const [note, setNote] = useState('');

  const issueUrl = (() => {
    const params = new URLSearchParams({
      title: `Docs feedback: ${title}`,
      labels: 'documentation',
      body: [`**Page:** ${url}`, `**Rating:** ${rating ?? 'not given'}`, '', note.trim() || '<!-- What was missing, wrong, or unclear? -->'].join(
        '\n',
      ),
    });
    return `${repoUrl}/issues/new?${params.toString()}`;
  })();

  return (
    <div className="not-prose mt-10 rounded-xl border bg-fd-card p-4">
      <div className="flex flex-wrap items-center gap-3">
        <p className="text-sm font-medium">Was this page helpful?</p>
        <div className="flex gap-1.5" role="group" aria-label="Rate this page">
          {(
            [
              ['helpful', ThumbsUp, 'Yes'],
              ['not helpful', ThumbsDown, 'No'],
            ] as const
          ).map(([value, Icon, label]) => (
            <button
              key={value}
              type="button"
              aria-pressed={rating === value}
              onClick={() => setRating(value)}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs transition-colors',
                rating === value ? 'border-fd-primary bg-fd-primary/10 text-fd-primary' : 'hover:bg-fd-accent',
              )}
            >
              <Icon className="size-3.5" aria-hidden /> {label}
            </button>
          ))}
        </div>
      </div>
      {rating ? (
        <div className="mt-3 space-y-2">
          <label className="block text-xs text-fd-muted-foreground" htmlFor="feedback-note">
            {rating === 'helpful' ? 'Anything we should keep or add? (optional)' : 'What was missing, wrong, or unclear?'}
          </label>
          <textarea
            id="feedback-note"
            value={note}
            onChange={(event) => setNote(event.target.value)}
            rows={3}
            className="w-full rounded-md border bg-fd-background px-2.5 py-2 text-sm"
          />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-[11px] text-fd-muted-foreground">Opens a prefilled GitHub issue. Nothing is sent until you submit it there.</p>
            <a
              href={issueUrl}
              target="_blank"
              rel="noreferrer noopener"
              className="not-external inline-flex items-center gap-1.5 rounded-md bg-fd-primary px-3 py-1.5 text-xs font-medium text-fd-primary-foreground hover:opacity-90"
            >
              Send feedback on GitHub <ExternalLink className="size-3" aria-hidden />
            </a>
          </div>
        </div>
      ) : null}
    </div>
  );
}
