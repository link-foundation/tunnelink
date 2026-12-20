/**
 * Example module type definitions
 * Replace this with your actual type definitions
 */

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
}
export declare function readConfig(text: string, format?: string): Input;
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
export declare function testPaths(c: Config): Promise<Health[]>;
export declare function serve(c: Config): Promise<Handle>;
export declare function reverse(c: Config): Promise<Handle>;
export declare function runEngine(c: Config): Promise<Handle>;
export declare function diagnose(c: Config): Promise<Record<string, unknown>>;
export declare class Pool {
  constructor(c: Config);
  refresh(): Promise<Health[]>;
}
