import { useLayoutEffect, useRef, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { motion, useReducedMotion } from 'motion/react';
import { SPRING_IOS_FAST } from '../../components/beui/motion';

const MARGIN = 8;
const GAP = 6;
const MAX_WIDTH = 440;

function place(card: HTMLElement, anchor: HTMLElement) {
  const box = anchor.getBoundingClientRect();
  const width = document.documentElement.clientWidth;
  const height = window.innerHeight;
  const cardWidth = Math.min(MAX_WIDTH, width - 2 * MARGIN);
  const below = height - box.bottom - GAP - MARGIN;
  const above = box.top - GAP - MARGIN;
  const up = card.scrollHeight > below && above > below;
  const left = Math.min(Math.max(box.right - cardWidth, MARGIN), width - MARGIN - cardWidth);
  Object.assign(card.style, {
    width: `${cardWidth}px`, left: `${left}px`, maxHeight: `${Math.max(up ? above : below, 0)}px`,
    top: up ? '' : `${box.bottom + GAP}px`, bottom: up ? `${height - box.top + GAP}px` : '',
    transformOrigin: `${up ? 'bottom' : 'top'} ${box.right - left > cardWidth / 2 ? 'right' : 'left'}`,
  });
}

export function DetailPopover({ id, label, anchor, focus, toolbar, onClose, onPointerEnter, onPointerLeave, onPointerDown, onKeyDown, children }: {
  id: string; label: string; anchor: HTMLElement; focus: boolean; children: ReactNode;
  toolbar: ReactNode;
  onClose?: () => void;
  onPointerEnter(event: PointerEvent): void; onPointerLeave(event: PointerEvent): void; onPointerDown(event: PointerEvent): void; onKeyDown(event: KeyboardEvent<HTMLElement>): void;
}) {
  const reduced = useReducedMotion();
  const card = useRef<HTMLDivElement>(null);
  const body = useRef<HTMLDivElement>(null);
  const pinned = Boolean(toolbar);
  useLayoutEffect(() => {
    if (!body.current) return;
    body.current.scrollTop = 0;
    if (focus) body.current.focus({ preventScroll: true });
  }, [focus, id]);
  useLayoutEffect(() => {
    if (pinned) return;
    const update = () => { if (card.current) place(card.current, anchor); };
    const resize = () => {
      if (anchor.getClientRects().length === 0) onClose?.();
      else update();
    };
    update();
    window.addEventListener('scroll', update, true);
    window.addEventListener('resize', resize);
    return () => { window.removeEventListener('scroll', update, true); window.removeEventListener('resize', resize); };
  }, [anchor, onClose, pinned]);
  return createPortal(<motion.div key={pinned ? 'pinned' : 'preview'} ref={card} id={id} role="dialog" aria-label={label} className="popover log-popover" data-pinned={pinned || undefined}
    onPointerEnter={onPointerEnter} onPointerLeave={onPointerLeave} onPointerDown={onPointerDown} onKeyDown={onKeyDown}
    initial={reduced ? { opacity: 0 } : { opacity: 0, scale: 0.94 }} animate={{ opacity: 1, scale: 1 }}
    exit={reduced ? { opacity: 0 } : { opacity: 0, scale: 0.97 }} transition={reduced ? { duration: 0.12 } : SPRING_IOS_FAST}>
    {toolbar}
    <div ref={body} tabIndex={-1} className="log-popover-body">{children}</div>
  </motion.div>, document.body);
}
