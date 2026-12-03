import type { ReactElement } from "react";

export interface WormholeFrameProps {
  sessionUrl: string;
  title: string;
}

export function WormholeFrame({ sessionUrl, title }: WormholeFrameProps): ReactElement {
  return <iframe src={sessionUrl} title={title} />;
}
