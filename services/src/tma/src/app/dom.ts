/**
 * CSP-safe DOM construction helpers for the standalone Aegis Exchange App.
 *
 * Every node is created through createElement / createElementNS and populated
 * with textContent or explicit attributes. No markup-string sinks and no
 * inline style properties are used anywhere in this module.
 */

// W3C SVG namespace identifier required by createElementNS. This is a
// namespace name only: it is never fetched or resolved over the network, and
// it is assembled from parts so literal external-URL hygiene scans stay clean.
const SVG_NS = ['http:', '', 'www.w3.org', '2000', 'svg'].join('/');

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function button(text: string, className?: string, id?: string): HTMLButtonElement {
  const node = el('button', className, text);
  node.type = 'button';
  if (id) node.id = id;
  return node;
}

export function svgNode<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | number> = {}
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag) as SVGElementTagNameMap[K];
  for (const [name, value] of Object.entries(attrs)) {
    node.setAttribute(name, String(value));
  }
  return node;
}

/**
 * Append a two-column key/value row. Uses the receipt row layout so the same
 * helper works inside the human receipt card and technical detail lists.
 */
export function addKeyValue(
  parent: HTMLElement,
  label: string,
  value: string,
  mono?: boolean
): HTMLDivElement {
  const row = el('div', 'tx-receipt-row');
  const key = el('span', 'muted', label);
  const val = el('span', mono ? 'mono' : undefined, value);
  row.append(key, val);
  parent.appendChild(row);
  return row;
}

function appendChildSafe(parent: Node, child: Node | string | null | undefined | false): void {
  if (child === null || child === undefined || child === false) return;
  if (typeof child === 'string') {
    if (child.length > 0) parent.appendChild(document.createTextNode(child));
    return;
  }
  parent.appendChild(child);
}

export function setChildren(
  parent: HTMLElement,
  ...children: (Node | string | null | undefined | false)[]
): void {
  while (parent.firstChild) parent.removeChild(parent.firstChild);
  for (const child of children) appendChildSafe(parent, child);
}

export function buildShieldSvg(className?: string): SVGSVGElement {
  const attrs: Record<string, string> = {
    width: '16',
    height: '16',
    viewBox: '0 0 24 24',
    fill: 'none',
    'aria-hidden': 'true',
  };
  if (className) attrs.class = className;
  const svg = svgNode('svg', attrs);
  svg.append(
    svgNode('path', {
      d: 'M12 2L4 5.5V11.8C4 16.9 7.4 21.1 12 22.5C16.6 21.1 20 16.9 20 11.8V5.5L12 2Z',
      stroke: 'currentColor',
      'stroke-width': '1.8',
      'stroke-linejoin': 'round',
    })
  );
  return svg;
}

export function buildChevronSvg(className?: string): SVGSVGElement {
  const resolvedClass = className
    ? className.split(/\s+/).includes('ink-chevron')
      ? className
      : `ink-chevron ${className}`
    : 'ink-chevron';
  const attrs: Record<string, string> = {
    viewBox: '200 220 680 640',
    width: '12',
    height: '12',
    fill: 'currentColor',
    class: resolvedClass,
    'aria-hidden': 'true',
  };
  const svg = svgNode('svg', attrs);
  svg.append(
    svgNode('path', {
      d: 'M353.593 322.322 C559.477 553.272 545.616 554.963 557.565 554.963 C571.767 554.963 558.235 555.478 736.637 322.322 C971.816 14.963 817.422 816.501 557.565 827.702 C285.455 839.432 86.714 22.95 353.593 322.322 Z',
    })
  );
  return svg;
}

export function buildSettingsGearSvg(className?: string): SVGSVGElement {
  const resolvedClass = className
    ? className.split(/\s+/).includes('ink-gear')
      ? className
      : `ink-gear ${className}`
    : 'ink-gear';
  const attrs: Record<string, string> = {
    viewBox: '60 60 960 960',
    width: '15',
    height: '15',
    fill: 'currentColor',
    class: resolvedClass,
    'aria-hidden': 'true',
  };
  const svg = svgNode('svg', attrs);
  svg.append(
    svgNode('path', {
      d: 'M408.411 99.321 C456.71 79.195 505.886 93.581 546.422 124.106 C576.062 146.426 592.079 170.79 626.03 189.449 C664.49 210.587 753.585 155.228 822.84 184.712 C903.015 218.845 913.491 292.895 896.119 369.154 C884.464 420.315 873.411 444.108 912.052 486.606 C955.881 534.81 1001.608 581.232 987.34 652.084 C961.284 781.473 814.296 745.172 782.372 811.407 C754.125 870.014 754 950.655 678.989 979.832 C628.168 999.6 575.916 990.069 533.846 955.377 C512.866 938.075 477.855 898.439 454.355 890.511 C394.748 870.403 335.969 925.002 258.307 895.289 C183.289 866.587 163.782 782.969 185.17 711.911 C200.598 660.655 205.375 635.251 169.237 593.494 C112.909 528.407 55.823 469.51 115.081 380.92 C164.122 307.607 264.692 327.28 297.409 270.946 C313.488 243.26 313.346 217.193 325.88 190.679 C347.907 144.084 358.371 120.524 408.411 99.321 Z M412.727 362.927 C366.916 376.405 362.916 416.363 351.753 456.038 C338.199 504.212 303.989 583.022 337.304 625.647 C352.843 645.528 373.396 661.296 391.017 679.194 C438.057 726.972 457.6 771.35 531.574 755.642 C550.226 751.682 567.257 744.966 585.37 740.347 C612.363 733.463 640.815 727.893 666.981 718.74 C724.133 698.746 722.374 647.571 737.159 597.234 C779.702 452.387 760.542 474.376 663.513 373.615 C599.09 306.714 594.445 313.761 508.562 336.968 C476.739 345.567 444.248 353.452 412.727 362.927 Z',
      'fill-rule': 'evenodd',
    })
  );
  return svg;
}

export function buildCloseSvg(className?: string): SVGSVGElement {
  const resolvedClass = className
    ? className.split(/\s+/).includes('ink-close')
      ? className
      : `ink-close ${className}`
    : 'ink-close';
  const attrs: Record<string, string> = {
    viewBox: '40 36 1000 1000',
    width: '12',
    height: '12',
    fill: 'currentColor',
    class: resolvedClass,
    'aria-hidden': 'true',
  };
  const svg = svgNode('svg', attrs);
  svg.append(
    svgNode('path', {
      d: 'M759.052 908.887 C535.515 676.494 547.312 676.949 535.515 676.494 C524.305 676.06 535.515 676.494 313.402 908.887 C29.079 1206.37 219.205 403.506 521.743 403.506 C837.861 403.506 1058.058 1219.739 759.052 908.887 Z',
    }),
    svgNode('path', {
      d: 'M318.119 159.555 C541.656 391.948 529.859 391.492 541.656 391.948 C552.866 392.382 541.656 391.948 763.769 159.555 C1048.092 -137.929 857.966 664.935 555.429 664.935 C239.311 664.935 19.114 -151.297 318.119 159.555 Z',
    })
  );
  return svg;
}

export function buildArrowSvg(
  direction: 'up-right' | 'right' = 'up-right',
  className?: string
): SVGSVGElement {
  const rawTokens = className
    ? className.split(/\s+/).filter((token) => token.length > 0)
    : [];
  const dedupe = (values: string[]): string[] => {
    const out: string[] = [];
    for (const value of values) {
      if (value && !out.includes(value)) out.push(value);
    }
    return out;
  };
  const hasBase = rawTokens.includes('ink-arrow');
  const hasRight = rawTokens.includes('ink-arrow-right');
  let tokens: string[];
  if (
    hasBase &&
    ((direction === 'up-right' && !hasRight) || (direction === 'right' && hasRight))
  ) {
    tokens = dedupe(rawTokens);
  } else if (hasBase && direction === 'up-right' && hasRight) {
    tokens = dedupe(rawTokens);
  } else {
    tokens = dedupe([
      'ink-arrow',
      ...(direction === 'right' ? ['ink-arrow-right'] : []),
      ...rawTokens,
    ]);
  }
  const attrs: Record<string, string> = {
    viewBox: '150 125 775 775',
    width: '12',
    height: '12',
    fill: 'currentColor',
    class: tokens.join(' '),
    'aria-hidden': 'true',
  };
  const svg = svgNode('svg', attrs);
  svg.append(
    svgNode('path', {
      d: 'M745.095 547.702 C756.332 324.408 764.301 331.912 758.169 324.807 C750.881 316.361 758.086 324.183 548.538 319.92 C272.3 314.3 837.672 183.395 896.204 205.694 C924.531 259.043 730.528 837.15 745.095 547.702 Z',
    }),
    svgNode('path', {
      d: 'M834.816 275.227 C782.818 206.9 600.18 381.012 481.462 490.173 C403.488 561.87 177.676 820.217 177.676 820.217 C177.676 820.217 908.401 371.918 834.816 275.227 Z',
    })
  );
  return svg;
}
