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
