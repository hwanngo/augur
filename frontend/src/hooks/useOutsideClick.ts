import React, { useEffect, useRef, useState } from 'react';

/**
 * Tracks "is this element open" + closes it when the user mousedown's outside the ref'd container.
 * Returns [open, setOpen, containerRef]. Shared by Dropdown and any popover.
 */
const useOutsideClick = (): [
  boolean,
  React.Dispatch<React.SetStateAction<boolean>>,
  React.RefObject<HTMLDivElement | null>,
] => {
  const elementRef = useRef<HTMLDivElement>(null);
  const [showElement, setShowElement] = useState<boolean>(false);

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (elementRef.current && !elementRef.current.contains(event.target as Node)) {
        setShowElement(false);
      }
    };
    if (showElement) {
      document.addEventListener('mousedown', handleClickOutside);
    }
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, [showElement]);

  return [showElement, setShowElement, elementRef];
};

export default useOutsideClick;
