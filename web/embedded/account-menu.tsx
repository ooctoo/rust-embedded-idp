import { useEffect, useId, useRef, useState } from "react";
import styles from "./account-menu.module.css";

export function AccountMenu({ name, email, logoutLabel, disabled, onLogout }: {
  name: string; email?: string; logoutLabel: string; disabled: boolean; onLogout: () => void;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const item = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    item.current?.focus();
    function outside(event: PointerEvent) {
      if (event.target instanceof Node && !root.current?.contains(event.target)) setOpen(false);
    }
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [open]);

  function close() {
    setOpen(false);
    trigger.current?.focus();
  }
  return <div ref={root} className={styles.menu} onBlur={event => {
    if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
  }} onKeyDown={event => {
    if (open && event.key === "Escape") { event.preventDefault(); close(); }
  }}>
    <button type="button" ref={trigger} title={name} className={styles.trigger} disabled={disabled}
      aria-haspopup="menu" aria-expanded={open} aria-controls={open ? id : undefined}
      onClick={() => setOpen(!open)} onKeyDown={event => {
        if (event.key === "ArrowDown" || event.key === "ArrowUp") {event.preventDefault(); setOpen(true);}
      }}><span>{name}</span></button>
    {open && <div className={styles.popup}>
      {email && <div className={styles.email} id={id + "-email"}>{email}</div>}
      <div id={id} role="menu" aria-label={name} aria-describedby={email ? id + "-email" : undefined}>
        <button type="button" role="menuitem" ref={item} disabled={disabled}
          onClick={() => {close(); onLogout();}}>{logoutLabel}</button>
      </div>
    </div>}
  </div>;
}
