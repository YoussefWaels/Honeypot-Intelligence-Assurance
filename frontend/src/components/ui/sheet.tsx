import { X } from 'lucide-react';
import { useEffect, useId, useRef, type ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { Button } from './button';

/**
 * A panel at the edge of the screen. It uses the browser's own modal dialog, which keeps focus inside
 * and closes with Escape, without the injected styles that the content security policy blocks.
 */
export function Sheet({
  title,
  side = 'right',
  onClose,
  children,
}: {
  title: string;
  side?: 'left' | 'right';
  onClose: () => void;
  children: ReactNode;
}): ReactNode {
  const dialog = useRef<HTMLDialogElement>(null),
    titleId = useId();
  useEffect(() => {
    // The dialog leaves the page before it can return the focus itself.
    const element = dialog.current,
      opener = document.activeElement;
    element?.showModal();
    return () => {
      element?.close();
      if (opener instanceof HTMLElement) opener.focus();
    };
  }, []);
  return (
    <dialog
      ref={dialog}
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
      className={cn(
        'fixed inset-y-0 m-0 h-dvh max-h-none max-w-none bg-panel text-text backdrop:bg-black/60',
        side === 'right' ? 'right-0 left-auto w-full border-l sm:w-[34rem]' : 'left-0 w-64 border-r',
      )}
    >
      <div className="flex h-full flex-col">
        <div className="flex items-center justify-between gap-4 border-b px-5 py-3">
          <h2 id={titleId} className="font-display text-[21px] font-[650]">
            {title}
          </h2>
          <Button variant="outline" size="icon" aria-label="Close" onClick={onClose}>
            <X aria-hidden />
          </Button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
      </div>
    </dialog>
  );
}
