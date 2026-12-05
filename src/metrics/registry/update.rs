// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Jesof

//! Metric update logic: delegates to domain modules.

use crate::mikrotik::RouterMetrics;

use super::{CounterUpdateMode, MetricsRegistry};

impl MetricsRegistry {
    /// Update metrics from collected router data
    pub fn update_metrics(&self, metrics: &RouterMetrics) {
        self.update_metrics_with_mode(metrics, CounterUpdateMode::Apply);
    }

    /// Update metrics but skip counter increments (baseline only).
    pub fn update_metrics_baseline(&self, metrics: &RouterMetrics) {
        self.update_metrics_with_mode(metrics, CounterUpdateMode::BaselineOnly);
    }

    fn update_metrics_with_mode(&self, metrics: &RouterMetrics, mode: CounterUpdateMode) {
        let router_label = crate::metrics::labels::RouterLabels {
            router: metrics.router_name.clone(),
        };
        self.record_group_status(&router_label, &metrics.collection_status);

        let system_interfaces_state = metrics.collection_status.system_interfaces_state();
        self.interface.update(
            &metrics.router_name,
            &metrics.interfaces,
            system_interfaces_state,
            mode,
        );
        if system_interfaces_state.any_ok() {
            self.system.update(&metrics.router_name, &metrics.system);
        }

        self.conntrack.update(
            &metrics.router_name,
            &metrics.connection_tracking,
            metrics.collection_status.conntrack_state(),
        );

        let wireguard_state = metrics.collection_status.wireguard_state();
        if wireguard_state.any_ok() {
            self.wireguard
                .update(&metrics.router_name, &metrics.wireguard_peers);
        }

        self.certificate.update(
            &metrics.router_name,
            &metrics.certificate_stats,
            metrics.collection_status.certificates_state(),
        );

        self.firewall.update(
            &metrics.router_name,
            &metrics.firewall_rules,
            metrics.collection_status.firewall_state(),
            mode,
        );
    }
}
