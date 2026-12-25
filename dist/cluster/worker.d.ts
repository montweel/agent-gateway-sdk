import type { WorkerServices } from "../core";
import type { LicenseStatus } from "../core/license";
import type { Peer } from "./peer";
import type { WorkerInit } from "./protocol";
export declare function workerServices(peer: Peer, init: WorkerInit): {
    services: WorkerServices;
    setLicense(s: LicenseStatus): void;
    forgetPins(): void;
};
