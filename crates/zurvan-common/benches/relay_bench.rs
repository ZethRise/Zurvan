#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    PooledBuf, RelayConfig, SizeClass, TrafficCounters, copy_bidirectional_pooled,
};

fn bench_slab_pool_acquire_release(c: &mut Criterion) {
    // Prime the thread-local pool so steady-state measures pure pool hits.
    drop(PooledBuf::acquire(SizeClass::Small));
    drop(PooledBuf::acquire(SizeClass::XLarge));

    let mut group = c.benchmark_group("slab_pool");
    group.bench_function("acquire_release_4k", |b| {
        b.iter(|| {
            let slab = PooledBuf::acquire(SizeClass::Small);
            std::hint::black_box(slab.slab_len());
        });
    });
    group.bench_function("acquire_release_64k", |b| {
        b.iter(|| {
            let slab = PooledBuf::acquire(SizeClass::XLarge);
            std::hint::black_box(slab.slab_len());
        });
    });
    group.finish();
}

fn bench_pooled_relay_throughput(c: &mut Criterion) {
    // 4 MiB transfer per iteration to measure sustained throughput cleanly.
    const TRANSFER_BYTES: usize = 4 * 1024 * 1024;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let payload = Arc::new(vec![0x5A_u8; 64 * 1024]);

    let mut group = c.benchmark_group("pooled_relay");
    group.throughput(Throughput::Bytes(TRANSFER_BYTES as u64));
    group.sample_size(20);

    group.bench_function("duplex_4mib_adaptive", |b| {
        b.to_async(&rt).iter(|| {
            let payload = Arc::clone(&payload);
            async move {
                let (mut client, mut proxy_a) = tokio::io::duplex(256 * 1024);
                let (mut proxy_b, mut upstream) = tokio::io::duplex(256 * 1024);

                let counters = TrafficCounters::new();
                let cancel = CancellationToken::new();

                let writer = tokio::spawn(async move {
                    let mut remaining = TRANSFER_BYTES;
                    while remaining > 0 {
                        let chunk = remaining.min(payload.len());
                        client.write_all(&payload[..chunk]).await.unwrap();
                        remaining -= chunk;
                    }
                    client.shutdown().await.unwrap();
                });

                let reader = tokio::spawn(async move {
                    let mut sink = vec![0_u8; 64 * 1024].into_boxed_slice();
                    let mut total = 0_usize;
                    loop {
                        let n = upstream.read(&mut sink).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        total += n;
                    }
                    upstream.shutdown().await.unwrap();
                    total
                });

                let stats = copy_bidirectional_pooled(
                    &mut proxy_a,
                    &mut proxy_b,
                    &counters,
                    &cancel,
                    RelayConfig {
                        initial_class: SizeClass::XLarge,
                        max_class: SizeClass::XLarge,
                        ..RelayConfig::default()
                    },
                )
                .await
                .unwrap();

                writer.await.unwrap();
                let read_total = reader.await.unwrap();
                debug_assert_eq!(read_total, TRANSFER_BYTES);
                debug_assert_eq!(stats.a_to_b, TRANSFER_BYTES as u64);
            }
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_slab_pool_acquire_release,
    bench_pooled_relay_throughput
);
criterion_main!(benches);
