import { PrismaClient } from "../node_modules/.prisma/client/index.js";
import { PrismaBetterSqlite3 } from "@prisma/adapter-better-sqlite3";
import { dbPath } from "./databasePath.js";

export { dbPath };
const adapter = new PrismaBetterSqlite3({ url: dbPath });
export default new PrismaClient({ adapter });
