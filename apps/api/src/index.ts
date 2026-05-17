import { env } from "./config";
import { createApp } from "./app";
import { logger } from "./utils/logger";

const app = createApp();

app.listen(env.API_PORT, () => {
  logger.info(`API server running on ${env.API_ORIGIN}`);
});
