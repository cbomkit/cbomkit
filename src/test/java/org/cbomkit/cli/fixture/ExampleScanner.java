package org.cbomkit.cli.fixture;

import jakarta.annotation.Nonnull;

import org.cbomkit.cli.scan.ScanRequest;
import org.cbomkit.cli.scan.ScannerPlugin;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;

public final class ExampleScanner implements ScannerPlugin {
    @Override
    @Nonnull
    public String commandName() {
        return "example";
    }

    @Override
    @Nonnull
    public String description() {
        return "Scan an example target.";
    }

    @Override
    @Nonnull
    public String targetLabel() {
        return "EXAMPLE";
    }

    @Override
    @Nonnull
    public Bom scan(@Nonnull ScanRequest request) {
        // Echo the target as a component so the test can identify which provider ran.
        Component component = new Component();
        component.setType(Component.Type.FILE);
        component.setName(request.target());

        Bom bom = new Bom();
        bom.addComponent(component);
        return bom;
    }
}
