"use client";

import Link from "next/link";
import { useState } from "react";
import styles from "@/app/page.module.css";

const STARS = [
  [124, 58, 1.3, 0.72],
  [218, 112, 1.0, 0.55],
  [292, 42, 1.6, 0.8],
  [376, 168, 1.1, 0.6],
  [448, 86, 1.4, 0.75],
  [534, 54, 0.9, 0.5],
  [618, 134, 1.2, 0.62],
  [692, 72, 1.0, 0.5],
  [788, 48, 1.5, 0.78],
  [854, 118, 1.1, 0.58],
  [944, 66, 1.3, 0.7],
  [1028, 142, 1.0, 0.55],
  [1112, 52, 1.6, 0.82],
  [1196, 108, 1.2, 0.65],
  [1288, 76, 1.4, 0.74],
  [1362, 148, 1.1, 0.58],
  [86, 198, 1.1, 0.5],
  [174, 246, 1.3, 0.62],
  [338, 224, 0.9, 0.48],
  [496, 192, 1.2, 0.52],
  [976, 188, 1.2, 0.54],
  [1148, 228, 1.4, 0.66],
  [1318, 212, 1.0, 0.5],
  [1396, 264, 1.2, 0.55],
] as const;

type RidgeConfig = {
  id: string;
  crest: (x: number) => number;
  contours: number;
  step: number;
  growth: number;
  borderWidth: number;
  strokeStart: string;
  strokeMid: string;
  strokeEnd: string;
  maxOpacity: number;
  minOpacity: number;
  waveAmp: number;
  waveFreq: number;
  wavePhase: number;
  bottomY: number;
};

function smoothPath(points: ReadonlyArray<readonly [number, number]>): string {
  if (points.length === 0) return "";
  let d = `M${points[0][0].toFixed(1)} ${points[0][1].toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[Math.max(0, i - 1)];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[Math.min(points.length - 1, i + 2)];
    const cp1x = p1[0] + (p2[0] - p0[0]) / 6;
    const cp1y = p1[1] + (p2[1] - p0[1]) / 6;
    const cp2x = p2[0] - (p3[0] - p1[0]) / 6;
    const cp2y = p2[1] - (p3[1] - p1[1]) / 6;
    d += ` C${cp1x.toFixed(1)} ${cp1y.toFixed(1)} ${cp2x.toFixed(1)} ${cp2y.toFixed(1)} ${p2[0].toFixed(1)} ${p2[1].toFixed(1)}`;
  }
  return d;
}

function gaussian(x: number, center: number, width: number): number {
  const z = (x - center) / width;
  return Math.exp(-(z * z));
}

function buildRidgeGeometry(config: RidgeConfig) {
  const xs: number[] = [];
  for (let x = -20; x <= 1460; x += 40) xs.push(x);
  if (xs[xs.length - 1] !== 1460) xs.push(1460);

  const crestPoints = xs.map((x) => [x, config.crest(x)] as const);
  const crestPath = smoothPath(crestPoints);
  const fillPath = `${crestPath} L1480 ${config.bottomY} L-40 ${config.bottomY} Z`;

  const contourPaths = Array.from({ length: config.contours }, (_, idx) => {
    const i = idx + 1;
    const t = i / config.contours;
    const offset = i * config.step + i * i * config.growth;
    const pts = xs.map((x) => {
      const centerLift = gaussian(x, 720, 360) * (i * 0.65);
      const ripple = Math.sin(x * config.waveFreq + i * 0.24 + config.wavePhase) * config.waveAmp * (0.4 + t * 0.6);
      const y = config.crest(x) + offset - centerLift + ripple;
      return [x, y] as const;
    });
    const opacity = config.maxOpacity - t * (config.maxOpacity - config.minOpacity);
    return {
      key: i,
      d: smoothPath(pts),
      opacity: Number(opacity.toFixed(3)),
    };
  });

  return { crestPath, fillPath, contourPaths };
}

const BACK_RIDGE: RidgeConfig = {
  id: "ridge-back",
  crest: (x) =>
    364 -
    66 * gaussian(x, 135, 165) -
    44 * gaussian(x, 1290, 170) +
    76 * gaussian(x, 720, 330) +
    8 * Math.sin(x * 0.0085 + 0.6),
  contours: 22,
  step: 5.2,
  growth: 0.16,
  borderWidth: 1.7,
  strokeStart: "#d24926",
  strokeMid: "#ffd196",
  strokeEnd: "#d24926",
  maxOpacity: 0.62,
  minOpacity: 0.12,
  waveAmp: 3.5,
  waveFreq: 0.0065,
  wavePhase: 0.4,
  bottomY: 660,
};

const MID_RIDGE: RidgeConfig = {
  id: "ridge-mid",
  crest: (x) =>
    436 -
    34 * gaussian(x, 720, 260) -
    32 * gaussian(x, 1020, 190) +
    18 * gaussian(x, 240, 190) +
    7 * Math.sin(x * 0.009 - 0.5),
  contours: 22,
  step: 5.5,
  growth: 0.18,
  borderWidth: 1.9,
  strokeStart: "#de532c",
  strokeMid: "#ffe6b3",
  strokeEnd: "#de532c",
  maxOpacity: 0.72,
  minOpacity: 0.12,
  waveAmp: 4,
  waveFreq: 0.007,
  wavePhase: 1.8,
  bottomY: 660,
};

const FRONT_RIDGE: RidgeConfig = {
  id: "ridge-front",
  crest: (x) =>
    482 -
    64 * gaussian(x, 270, 155) +
    36 * gaussian(x, 640, 230) -
    42 * gaussian(x, 1060, 185) +
    6 * Math.sin(x * 0.0075 + 2.1),
  contours: 20,
  step: 6.2,
  growth: 0.22,
  borderWidth: 2.1,
  strokeStart: "#c94322",
  strokeMid: "#ffbd78",
  strokeEnd: "#c94322",
  maxOpacity: 0.66,
  minOpacity: 0.08,
  waveAmp: 4.5,
  waveFreq: 0.006,
  wavePhase: 3.1,
  bottomY: 710,
};

const RIDGE_LAYERS = [
  { config: BACK_RIDGE, className: styles.ridgeBack, rippleClass: styles.ripple },
  { config: MID_RIDGE, className: styles.ridgeMid, rippleClass: `${styles.ripple} ${styles.rippleMid}` },
  { config: FRONT_RIDGE, className: styles.ridgeFront, rippleClass: `${styles.ripple} ${styles.rippleAlt}` },
].map((layer) => ({
  ...layer,
  geometry: buildRidgeGeometry(layer.config),
}));

export function Hero() {
  const [motionPaused, setMotionPaused] = useState(false);

  return (
    <header>
      <div className={styles.cover} data-paused={motionPaused ? "true" : undefined}>
        <div className={styles.landscape} aria-hidden="true">
          <div className={styles.sky}>
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              className={styles.skyImg}
              src="/horizon.webp"
              width={1440}
              height={610}
              alt=""
              fetchPriority="high"
            />
            <div className={styles.disc} />
          </div>
          <svg className={styles.stars} viewBox="0 0 1440 610" fill="none">
            {STARS.map(([cx, cy, r, opacity]) => (
              <circle key={`${cx}-${cy}`} cx={cx} cy={cy} r={r} fill="#fff4df" fillOpacity={opacity} />
            ))}
          </svg>
          {RIDGE_LAYERS.map(({ config, className, rippleClass, geometry }) => {
            const gradId = `${config.id}-stroke`;
            const clipId = `${config.id}-clip`;
            return (
              <svg key={config.id} className={className} viewBox="0 0 1440 610" fill="none">
                <defs>
                  <linearGradient id={gradId} x1="0" y1="0" x2="1440" y2="0" gradientUnits="userSpaceOnUse">
                    <stop offset="0%" stopColor={config.strokeStart} />
                    <stop offset="32%" stopColor={config.strokeMid} stopOpacity="0.92" />
                    <stop offset="50%" stopColor={config.strokeMid} />
                    <stop offset="68%" stopColor={config.strokeMid} stopOpacity="0.92" />
                    <stop offset="100%" stopColor={config.strokeEnd} />
                  </linearGradient>
                  <clipPath id={clipId}>
                    <path d={geometry.fillPath} />
                  </clipPath>
                </defs>
                <path d={geometry.fillPath} fill="#000" />
                <g clipPath={`url(#${clipId})`}>
                  {geometry.contourPaths.map((line) => (
                    <path
                      key={line.key}
                      d={line.d}
                      stroke={`url(#${gradId})`}
                      strokeWidth="1"
                      strokeOpacity={line.opacity}
                    />
                  ))}
                </g>
                <path
                  d={geometry.crestPath}
                  stroke={`url(#${gradId})`}
                  strokeWidth={config.borderWidth}
                  strokeLinecap="round"
                />
                <path
                  pathLength="100"
                  className={rippleClass}
                  d={geometry.crestPath}
                />
              </svg>
            );
          })}
        </div>
        <h1 id="hero-title">
          <span className={styles.title}>Wormhole <em>v2</em></span>
          <span className={styles.subtitle}>A hosted web proxy inside an iframe.</span>
        </h1>
        <button
          type="button"
          className={styles.motionToggle}
          aria-pressed={motionPaused}
          onClick={() => setMotionPaused((paused) => !paused)}
        >
          {motionPaused ? "Play motion" : "Pause motion"}
        </button>
      </div>
      <div className={styles.intro} data-reveal>
        <p className={styles.lead}>The visitor’s browser opens TLS to the target.</p>
        <p>Wormhole relays and meters the encrypted bytes.</p>
        <div className="actions">
          <Link className="button primary" id="demo" href="/demo">
            Open the demo
            <svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true">
              <path d="M3 13 13 3M4 3h9v9" fill="none" stroke="currentColor" strokeWidth="1.6" />
            </svg>
          </Link>
          <Link className="button" href="/docs">
            Read API docs
          </Link>
          <Link className="button" href="/cli">
            Wormhole CLI
          </Link>
          <Link className="button" href="/sdk">
            React SDK
          </Link>
        </div>
      </div>
    </header>
  );
}
