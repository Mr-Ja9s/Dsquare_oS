import React from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { ShieldAlert, ShieldCheck, Info, X } from 'lucide-react';
import { ToastNotification } from '../types/sdn';

interface ToastContainerProps {
  toasts: ToastNotification[];
  onDismiss: (id: string) => void;
}

export const ToastContainer: React.FC<ToastContainerProps> = ({
  toasts,
  onDismiss,
}) => {
  return (
    <div
      className="fixed bottom-5 right-5 z-50 flex w-[calc(100vw-2.5rem)] max-w-sm flex-col gap-2.5 pointer-events-none no-print"
      aria-live="polite"
      aria-atomic="false"
    >
      <AnimatePresence initial={false}>
        {toasts.map((toast) => {
          const isDanger = toast.variant === 'danger';
          const isSafe = toast.variant === 'safe';

          return (
            <motion.div
              key={toast.id}
              initial={{ opacity: 0, y: 14, scale: 0.98 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 10, scale: 0.98 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
              className={`pointer-events-auto rounded-2xl border p-4 shadow-2xl ${
                isDanger
                  ? 'border-[#E0203F] bg-[#140609] glow-red'
                  : isSafe
                  ? 'border-[#12A06F] bg-[#061811] glow-green'
                  : 'border-[#2C2C2C] bg-[#111111]'
              }`}
            >
              <div className="flex items-start gap-3">
                <div className="mt-0.5 shrink-0">
                  {isDanger ? (
                    <ShieldAlert className="h-4 w-4 text-[#E0203F]" />
                  ) : isSafe ? (
                    <ShieldCheck className="h-4 w-4 text-[#12A06F]" />
                  ) : (
                    <Info className="h-4 w-4 text-[#B5B5B5]" />
                  )}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-white">
                      {toast.title}
                    </p>
                    <span className="font-mono text-[10px] tabular-nums text-[#B5B5B5]">
                      {toast.timestamp}
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[#B5B5B5]">
                    {toast.message}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onDismiss(toast.id)}
                  aria-label="Dismiss notification"
                  className="rounded-md p-1 text-[#B5B5B5] transition-colors hover:bg-white/5 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </motion.div>
          );
        })}
      </AnimatePresence>
    </div>
  );
};
