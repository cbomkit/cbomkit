package org.cbomkit.cli;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.cyclonedx.model.component.evidence.Occurrence;

import java.util.UUID;

final class Assets {
    final Bom bom = new Bom();

    Component component(Component.Type type, String name, String path, Integer line) {
        // Give every reported asset its own reference and filesystem evidence.
        Component component = new Component();
        component.setType(type);
        component.setName(name);
        component.setBomRef(UUID.randomUUID().toString());
        Occurrence occurrence = new Occurrence();
        occurrence.setLocation(path);
        occurrence.setLine(line);
        Evidence evidence = new Evidence();
        evidence.addOccurrence(occurrence);
        component.setEvidence(evidence);

        // Keep the referenced object in the same report as its consumers.
        bom.addComponent(component);
        return component;
    }

    Component crypto(AssetType type, String name, String path, Integer line) {
        Component component = component(Component.Type.CRYPTOGRAPHIC_ASSET, name, path, line);
        CryptoProperties properties = new CryptoProperties();
        properties.setAssetType(type);
        component.setCryptoProperties(properties);
        return component;
    }

    Component material(RelatedCryptoMaterialType type, String name, String path, Integer line) {
        Component component = crypto(AssetType.RELATED_CRYPTO_MATERIAL, name, path, line);
        RelatedCryptoMaterialProperties properties = new RelatedCryptoMaterialProperties();
        properties.setType(type);
        component.getCryptoProperties().setRelatedCryptoMaterialProperties(properties);
        return component;
    }

    void dependsOn(Component parent, Component... children) {
        Dependency edge = new Dependency(parent.getBomRef());
        for (Component child : children) {
            edge.addDependency(new Dependency(child.getBomRef()));
        }
        bom.addDependency(edge);
    }

    static void property(Component component, String name, String value) {
        Property property = new Property();
        property.setName(name);
        property.setValue(value);
        component.addProperty(property);
    }
}
