/*
 * CBOMkit CLI
 * Copyright (C) 2026 PQCA
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.scan.file.material;

import com.ibm.mapper.mapper.openssl.OpenSslMessageDigestMapper;
import com.ibm.mapper.mapper.openssl.OpenSslTlsMapper;
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.List;

/** Builds a configuration and its configured assets from the settings approved by FileContext. */
public final class ConfigurationMapper {
    @Nonnull public static final String OPENSSL_FORMAT = "openssl";

    @Nonnull private static final OpenSslTlsMapper TLS = new OpenSslTlsMapper();

    @Nonnull
    private static final OpenSslMessageDigestMapper DIGESTS = new OpenSslMessageDigestMapper();

    private ConfigurationMapper() {}

    @Nonnull
    public static Configuration map(
            @Nonnull String format, @Nonnull String path, @Nonnull List<Setting> settings) {
        // Identical directive names in other formats can have different meanings.
        List<INode> assets = new ArrayList<>();
        if (OPENSSL_FORMAT.equals(format)) {
            for (Setting setting : settings) {
                assets.addAll(openSslAssets(setting, setting.locationIn(path)));
            }
        }

        // Preserve settings even when a value cannot be resolved to a specific asset.
        return new Configuration(format, path, settings, assets);
    }

    @Nonnull
    private static List<INode> openSslAssets(
            @Nonnull Setting setting, @Nonnull DetectionLocation location) {
        // Selectors such as DEFAULT or !aNULL name sets only OpenSSL itself can expand, so they
        // stay in the setting's value without an asset.
        String value = setting.value();
        return switch (setting.key()) {
            case "MinProtocol", "MaxProtocol" ->
                    TLS.protocolBound(value, location).<INode>map(tls -> tls).stream().toList();
            case "CipherString" ->
                    TLS.cipherString(value, location).<INode>map(tls -> tls).stream().toList();
            case "Ciphersuites" ->
                    TLS.cipherSuites(value, location).<INode>map(tls -> tls).stream().toList();
            // Curves is the older name of Groups.
            case "Groups", "Curves" -> List.copyOf(TLS.groups(value, location));
            case "default_md" ->
                    DIGESTS.parse(value, location).<INode>map(d -> d).stream().toList();
            default -> List.of();
        };
    }
}
