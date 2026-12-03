import type { ReactElement } from "react";

export interface WormholeFrameProps {
  sessionUrl: string;
  title: string;
}

export function WormholeFrame(props: WormholeFrameProps): ReactElement;
