import assert from "node:assert/strict"
import { describe, it } from "node:test"
import {
  hasActiveLessgravitySelfUpdater,
  isLessgravityEngineImage,
  isStaleLessgravityUpdaterContainer,
  selectStaleLessgravityContainers,
  selectStaleLessgravityImages,
  type DockerContainerSummary,
  type DockerImageSummary,
} from "../src/updater/docker-cleanup.js"

describe("Docker cleanup safety filters for lessgravity-engine updates", () => {
  it("identifies tagged and dangling lessgravity-engine images while ignoring unrelated images", () => {
    const taggedOld: DockerImageSummary = {
      Id: "sha256:old217",
      RepoTags: ["ghcr.io/lesgravity/lessgravity-engine:2.17"],
    }
    const danglingByDigest: DockerImageSummary = {
      Id: "sha256:dangling1",
      RepoTags: ["<none>:<none>"],
      RepoDigests: ["ghcr.io/lesgravity/lessgravity-engine@sha256:abc123"],
    }
    const danglingByLabel: DockerImageSummary = {
      Id: "sha256:dangling2",
      RepoTags: [],
      RepoDigests: [],
      Labels: { "org.opencontainers.image.source": "https://github.com/lesgravity/lessgravity-engine" },
    }
    const postgresImg: DockerImageSummary = {
      Id: "sha256:pg17",
      RepoTags: ["postgres:17-alpine"],
    }
    const nodeImg: DockerImageSummary = {
      Id: "sha256:node22",
      RepoTags: ["node:22-bookworm"],
    }
    const otherAppImg: DockerImageSummary = {
      Id: "sha256:ssopd",
      RepoTags: ["ssopd-api:latest"],
    }
    const unrelatedDangling: DockerImageSummary = {
      Id: "sha256:otherdangling",
      RepoTags: ["<none>:<none>"],
      RepoDigests: ["ghcr.io/other/app@sha256:999"],
    }

    assert.equal(isLessgravityEngineImage(taggedOld), true)
    assert.equal(isLessgravityEngineImage(danglingByDigest), true)
    assert.equal(isLessgravityEngineImage(danglingByLabel), true)
    assert.equal(isLessgravityEngineImage(postgresImg), false)
    assert.equal(isLessgravityEngineImage(nodeImg), false)
    assert.equal(isLessgravityEngineImage(otherAppImg), false)
    assert.equal(isLessgravityEngineImage(unrelatedDangling), false)
  })

  it("never deletes the active running engine image or any container-referenced image", () => {
    const containers: DockerContainerSummary[] = [
      {
        Id: "c_active",
        Names: ["/lessgravity-engine-local"],
        ImageID: "sha256:active227",
        State: "running",
      },
      {
        Id: "c_pg",
        Names: ["/lessgravity-postgres-local"],
        ImageID: "sha256:pg17",
        State: "running",
      },
      {
        Id: "c_other",
        Names: ["/ssopd-local-api"],
        ImageID: "sha256:ssopd",
        State: "exited",
      },
    ]

    const images: DockerImageSummary[] = [
      { Id: "sha256:active227", RepoTags: ["ghcr.io/lesgravity/lessgravity-engine:2.27"] },
      { Id: "sha256:old226", RepoTags: ["ghcr.io/lesgravity/lessgravity-engine:2.26"] },
      { Id: "sha256:old217", RepoTags: ["ghcr.io/lesgravity/lessgravity-engine:2.17"] },
      {
        Id: "sha256:dangling_lg",
        RepoTags: ["<none>:<none>"],
        RepoDigests: ["ghcr.io/lesgravity/lessgravity-engine@sha256:deadbeef"],
      },
      { Id: "sha256:pg17", RepoTags: ["postgres:17-alpine"] },
      { Id: "sha256:ssopd", RepoTags: ["ssopd-api:latest"] },
    ]

    const stale = selectStaleLessgravityImages(images, containers, ["sha256:active227"])
    assert.deepEqual(
      stale.map((i) => i.Id),
      ["sha256:old226", "sha256:old217", "sha256:dangling_lg"]
    )
  })

  it("only selects stopped rollback and self-updater helper containers", () => {
    const containers: DockerContainerSummary[] = [
      { Id: "1", Names: ["/lessgravity-engine-local"], State: "running" },
      { Id: "2", Names: ["/lessgravity-engine-local-rollback-1700000001"], State: "exited" },
      { Id: "3", Names: ["/lessgravity-self-updater-1700000002"], State: "exited" },
      { Id: "4", Names: ["/lessgravity-self-updater-1700000003"], State: "running" },
      { Id: "5", Names: ["/ssopd-local-api"], State: "exited" },
      { Id: "6", Names: ["/lessgravity-postgres-local"], State: "exited" },
    ]

    assert.equal(isStaleLessgravityUpdaterContainer(containers[1]), true)
    assert.equal(isStaleLessgravityUpdaterContainer(containers[2]), true)
    assert.equal(isStaleLessgravityUpdaterContainer(containers[3]), false)
    assert.equal(isStaleLessgravityUpdaterContainer(containers[4]), false)
    assert.equal(isStaleLessgravityUpdaterContainer(containers[5]), false)

    const stale = selectStaleLessgravityContainers(containers)
    assert.deepEqual(
      stale.map((c) => c.Id),
      ["2", "3"]
    )
  })

  it("NEVER kills a newly created self-updater container or deletes the newly pulled target image mid-update", () => {
    const nowMs = Date.now()
    const containers: DockerContainerSummary[] = [
      {
        Id: "c_engine",
        Names: ["/lessgravity-engine-local"],
        Image: "ghcr.io/lesgravity/lessgravity-engine:2.32",
        ImageID: "sha256:old232",
        State: "running",
      },
      {
        // Exact race condition: container just created (State: "created", 300ms before /start)
        Id: "c_updater_creating",
        Names: [`/lessgravity-self-updater-${nowMs - 300}`],
        ImageID: "sha256:old232",
        State: "created",
        Created: Math.floor((nowMs - 300) / 1000),
      },
      {
        // Even an exited helper younger than 3 minutes must not be touched mid-swap
        Id: "c_updater_fresh_exited",
        Names: [`/lessgravity-self-updater-${nowMs - 5_000}`],
        ImageID: "sha256:old232",
        State: "exited",
        Created: Math.floor((nowMs - 5_000) / 1000),
      },
    ]

    const images: DockerImageSummary[] = [
      { Id: "sha256:old232", RepoTags: ["ghcr.io/lesgravity/lessgravity-engine:2.32"] },
      { Id: "sha256:new235", RepoTags: ["ghcr.io/lesgravity/lessgravity-engine:2.35"] },
    ]

    assert.equal(hasActiveLessgravitySelfUpdater(containers, nowMs), true)
    assert.equal(isStaleLessgravityUpdaterContainer(containers[1], nowMs), false)
    assert.equal(isStaleLessgravityUpdaterContainer(containers[2], nowMs), false)
    assert.deepEqual(selectStaleLessgravityContainers(containers, nowMs), [])
    assert.deepEqual(
      selectStaleLessgravityImages(images, containers, ["sha256:old232"], [], nowMs),
      [],
      "Must NOT delete newly pulled 2.35 image while self-updater helper is active"
    )

    // Also verify keepImageTags protects a target tag even when no helper exists yet (during pull)
    const noHelperContainers = [containers[0]]
    assert.deepEqual(
      selectStaleLessgravityImages(
        images,
        noHelperContainers,
        ["sha256:old232"],
        ["ghcr.io/lesgravity/lessgravity-engine:2.35"],
        nowMs
      ),
      []
    )
  })
})
