package io.floci.aws.testing;

import io.quarkus.test.junit.QuarkusTestProfile;

import java.util.Map;

/**
 * EKS clusters run for real, each a k3s node on its VPC's Docker-backed network, under a resource namespace of their
 * own. Every setting is one its classes rely on: {@code EksPrivateEndpointDockerNightlyIntegrationTest} reaches a
 * private cluster's endpoint from a peered or attached VPC, and {@code ApsScraperDockerNightlyIntegrationTest} scrapes
 * a cluster from a collector in the cluster's VPC. Security group enforcement is off, as neither sets up rules for the
 * traffic it sends.
 */
public final class EksVpcNetworksProfile implements QuarkusTestProfile {

    @Override
    public Map<String, String> getConfigOverrides() {
        return Map.of("floci.services.ec2.mock", "false",
                "floci.services.ec2.vpc-networks.enabled", "true",
                "floci.network.security-group-enforcement.enabled", "false",
                "floci.services.eks.mock", "false",
                "floci.docker.resource-namespace", "eks-private-it");
    }
}
