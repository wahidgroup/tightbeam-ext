//! The harness that the scenarios of the store share: the event of an
//! expectation, a trace that refuses an event, and a scenario per body.

use tightbeam::testing::FaultModel;
use tightbeam::trace::TraceCollector;
use tightbeam::urn::Urn;
use tightbeam::{bps, urn, TightBeamError};

/// Whether the expectation of a scenario held.
pub const HELD: Urn<'static> = urn!("test", "event:store/held");

/// A trace whose fault model refuses every record of `event`, as a sink that
/// fails does.
#[allow(dead_code, reason = "a test binary without a refused event leaves it unused")]
pub fn refusing(event: Urn<'static>) -> TraceCollector {
	let refused = || TightBeamError::ChannelClosed;
	let model = FaultModel::default().with_event_fault(event, refused, bps!(10000));
	TraceCollector::new().with_fault_model(model)
}

/// A scenario per body: the body runs on the trace of the scenario, which
/// refuses the event that follows the spec, if any, and the spec grades
/// whether its expectation held.
macro_rules! scenarios {
	($($name:ident => ($body:ident, $spec:ident $(, $refused:ident)?)),+ $(,)?) => {
		$(
			::tightbeam::tb_scenario! {
				name: $name,
				config: $crate::common::scenarios!(@config $spec $(, $refused)?),
				environment Bare {
					exec: |::tightbeam::testing::SetupEnv { trace, .. }| async move {
						let held = $body(&trace).await.map_err(::std::io::Error::other)?;
						trace.event_with($crate::common::HELD, &[], held)?;
						Ok(())
					}
				}
			}
		)+
	};
	(@config $spec:ident) => {
		::tightbeam::testing::ScenarioConfig::builder().with_spec($spec::latest()).build()
	};
	(@config $spec:ident, $refused:ident) => {
		::tightbeam::testing::ScenarioConfig::builder()
			.with_spec($spec::latest())
			.with_trace($crate::common::refusing($refused))
			.build()
	};
}

pub(crate) use scenarios;
