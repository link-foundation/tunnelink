/**
 * Adds two numbers
 * @param a - First number
 * @param b - Second number
 * @returns Sum of a and b
 */
export declare const add: (a: number, b: number) => number;

/**
 * Multiplies two numbers
 * @param a - First number
 * @param b - Second number
 * @returns Product of a and b
 */
export declare const multiply: (a: number, b: number) => number;

/**
 * Delays execution for specified milliseconds
 * @param ms - Milliseconds to wait
 * @returns Promise that resolves after the delay
 */
export declare const delay: (ms: number) => Promise<void>;

export interface Config {
  listen: string;
  hostname?: string;
  client?: [string, ...string[]][];
  site?: [string, string, ...string[]][];
  target?: string;
  probe?: string;
  via: string[][];
  allow: string[];
  deny: string[];
  direct: string[];
  domains: string[];
  destinations: string[];
  timeout: number;
  interval: number;
  ipv6: boolean;
  dns?: string;
  routeCheck?: [string, string][];
  dnsCheck?: string;
  dnsExpected?: string;
  dnsResolver?: string;
  reverse?: string;
  cert?: string;
  key?: string;
  ca?: string;
  clientKey?: string;
  identity?: string;
  engine?: 'sing-box' | 'xray' | 'rust';
  image?: string;
  containerPort?: number | string;
}
export type Input = Partial<Omit<Config, 'via'>> & {
  via?: (string | string[])[];
};
export interface Health {
  index: number;
  ok: boolean;
  ms: number;
  failures: number;
}
export interface Handle {
  close(): void;
  closed?: Promise<unknown>;
  pool?: Pool;
  reload?(c: Config): void;
  inspector?: {
    history(): {
      id: number;
      method: string;
      status: number;
      bytes: number;
      ms: number;
    }[];
    replay(id: number): Promise<number>;
    clear(): void;
  };
}
export declare function readConfig(
  text: string,
  format?: string,
  sources?: ReadonlyMap<string, { rules: Record<string, unknown>[] }>
): Input;
export declare function normalize(data?: Input): Config;
export declare function allowed(c: Config, source: string): boolean;
export declare function serialize(
  c: Config,
  options?: { privateData?: boolean }
): string;
export declare function render(
  c: Config,
  tool?: string,
  options?: { privateData?: boolean }
): string;
export interface Endpoint {
  type: string;
  host: string;
  port: number;
  user: string;
  password: string;
  path: string;
  options: Record<string, string>;
}
export type Connector = (
  stream: import('node:stream').Duplex,
  hop: Endpoint,
  next: Endpoint
) => Promise<import('node:stream').Duplex | void>;
export interface NativeOptions {
  adapters?: Map<string, Connector>;
}
export declare function testPaths(
  c: Config,
  options?: NativeOptions
): Promise<Health[]>;
export declare function serve(
  c: Config,
  options?: NativeOptions & { inspect?: boolean }
): Promise<Handle>;
export declare function reverse(c: Config): Promise<Handle>;
export declare function runEngine(c: Config): Promise<Handle>;
export declare function diagnose(c: Config): Promise<Record<string, unknown>>;
export declare class Pool {
  constructor(c: Config);
  refresh(): Promise<Health[]>;
}
