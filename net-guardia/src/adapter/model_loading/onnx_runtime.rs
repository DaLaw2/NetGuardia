use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use macros::log;
use tract_onnx::prelude::*;
use tract_onnx::tract_hir::infer::Factoid;
use tract_onnx::tract_hir::internal::DimLike;

use crate::domain::detection::error::MLError;
use crate::domain::detection::log::MLLog;
use crate::domain::detection::manifest::{OutputHeadSpec, StageKind, output_semantic_is_matrix};
use crate::interface::detection::model_runtime::{ModelRuntime, ModelRuntimeLoader, RuntimeTensor};

type OnnxRunnableModel = Arc<TypedRunnableModel>;

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<OnnxRunnableModel>();
};

#[derive(Default)]
pub struct OnnxRuntimeLoader;

impl ModelRuntimeLoader for OnnxRuntimeLoader {
    fn load(&self, model_path: &Path, model_name: &str, features: usize) -> Result<Arc<dyn ModelRuntime>, MLError> {
        load_model(model_path, model_name, features).map(|model| Arc::new(model) as Arc<dyn ModelRuntime>)
    }
}

struct OnnxModel {
    name: String,
    model: OnnxRunnableModel,
}

impl ModelRuntime for OnnxModel {
    fn run_stage_batch(
        &self,
        rows: &[Vec<f32>],
        n_features: usize,
        stage_kind: StageKind,
        output_heads: &[OutputHeadSpec],
    ) -> Result<Vec<RuntimeTensor>, MLError> {
        let input = input_matrix(rows, n_features)?;
        match stage_kind {
            StageKind::Autoencoder => self.run_autoencoder_stage_input(input, rows.len(), n_features, output_heads),
            StageKind::Classifier | StageKind::Generic => self.run_generic_stage_input(input, rows.len(), output_heads),
        }
    }
}

impl OnnxModel {
    fn run_autoencoder_stage_input(
        &self,
        input: tract_ndarray::Array2<f32>,
        row_count: usize,
        n_features: usize,
        output_heads: &[OutputHeadSpec],
    ) -> Result<Vec<RuntimeTensor>, MLError> {
        let scores = self.run_autoencoder_input(input, row_count, n_features)?;
        let mut tensors = Vec::with_capacity(output_heads.len());
        for head in output_heads {
            tensors.push(RuntimeTensor::Scalar {
                name: head.name.clone(),
                values: scores.clone(),
            });
        }
        Ok(tensors)
    }

    fn run_generic_stage_input(
        &self,
        input: tract_ndarray::Array2<f32>,
        row_count: usize,
        output_heads: &[OutputHeadSpec],
    ) -> Result<Vec<RuntimeTensor>, MLError> {
        let result = self
            .model
            .run(tvec![input.into_tensor().into()])
            .map_err(|e| MLError::RuntimeFailed(self.name.clone(), e))?;
        let mut tensors = Vec::with_capacity(output_heads.len());
        for head in output_heads {
            if output_semantic_is_matrix(&head.semantic) {
                let view = output_at(&result, head.index, &self.name, &head.name)?
                    .to_plain_array_view::<f32>()
                    .map_err(|e| MLError::RuntimeFailed(self.name.clone(), e))?;
                let rows = collect_matrix_rows(view, row_count, &self.name, &head.name)?;
                tensors.push(RuntimeTensor::Matrix {
                    name: head.name.clone(),
                    rows,
                });
            } else {
                let values = collect_scalar_head(&result, head.index, row_count, &self.name, &head.name)?;
                tensors.push(RuntimeTensor::Scalar {
                    name: head.name.clone(),
                    values,
                });
            }
        }
        Ok(tensors)
    }

    fn run_autoencoder_input(
        &self,
        input: tract_ndarray::Array2<f32>,
        row_count: usize,
        n_features: usize,
    ) -> Result<Vec<f32>, MLError> {
        let result = self
            .model
            .run(tvec![input.clone().into_tensor().into()])
            .map_err(|e| MLError::RuntimeFailed(self.name.clone(), e))?;
        let output_view = output_at(&result, 0, &self.name, "autoencoder")?
            .to_plain_array_view::<f32>()
            .map_err(|e| MLError::RuntimeFailed(self.name.clone(), e))?;
        let output = output_view
            .into_dimensionality::<tract_ndarray::Ix2>()
            .map_err(|e| MLError::RuntimeFailed(self.name.clone(), e))?;
        ensure_autoencoder_output_shape(output.dim(), input.dim(), &self.name)?;
        ensure_finite_values(output.iter().copied(), &self.name, "autoencoder")?;
        let diff = input - output;
        let sq = &diff * &diff;

        let mut scores = Vec::with_capacity(row_count);
        let n_f = n_features as f32;
        for i in 0..row_count {
            scores.push(sq.row(i).sum() / n_f);
        }
        Ok(scores)
    }
}

fn output_at<'a>(
    outputs: &'a TVec<TValue>,
    index: usize,
    model_name: &str,
    head_name: &str,
) -> Result<&'a TValue, MLError> {
    outputs.get(index).ok_or_else(|| {
        MLError::RuntimeFailed(
            model_name.to_string(),
            format!(
                "{head_name} output missing: model returned {} output tensors, expected at least {}",
                outputs.len(),
                index + 1
            ),
        )
    })
}

fn collect_scalar_head(
    outputs: &TVec<TValue>,
    index: usize,
    row_count: usize,
    model_name: &str,
    head_name: &str,
) -> Result<Vec<f32>, MLError> {
    let view = output_at(outputs, index, model_name, head_name)?
        .to_plain_array_view::<f32>()
        .map_err(|e| MLError::RuntimeFailed(model_name.to_string(), e))?;
    let values = view.as_slice().ok_or_else(|| {
        MLError::RuntimeFailed(model_name.to_string(), format!("{head_name} output is not contiguous"))
    })?;
    if values.len() < row_count {
        return Err(MLError::RuntimeFailed(
            model_name.to_string(),
            format!(
                "{head_name} output has {} values, expected at least {row_count}",
                values.len()
            ),
        ));
    }
    ensure_finite_values(values[..row_count].iter().copied(), model_name, head_name)?;
    Ok(values[..row_count].to_vec())
}

fn collect_matrix_rows(
    view: tract_ndarray::ArrayViewD<'_, f32>,
    row_count: usize,
    model_name: &str,
    head_name: &str,
) -> Result<Vec<Vec<f32>>, MLError> {
    let matrix = view
        .into_dimensionality::<tract_ndarray::Ix2>()
        .map_err(|e| MLError::RuntimeFailed(model_name.to_string(), e))?;
    if matrix.nrows() < row_count {
        return Err(MLError::RuntimeFailed(
            model_name.to_string(),
            format!(
                "{head_name} output has {} rows, expected at least {row_count}",
                matrix.nrows()
            ),
        ));
    }
    (0..row_count)
        .map(|i| {
            let row: Vec<f32> = matrix.row(i).iter().copied().collect();
            ensure_finite_values(row.iter().copied(), model_name, head_name)?;
            Ok(row)
        })
        .collect()
}

fn ensure_autoencoder_output_shape(
    output_dim: (usize, usize),
    input_dim: (usize, usize),
    model_name: &str,
) -> Result<(), MLError> {
    if output_dim != input_dim {
        return Err(MLError::RuntimeFailed(
            model_name.to_string(),
            format!("autoencoder output shape {output_dim:?} does not match input shape {input_dim:?}"),
        ));
    }
    Ok(())
}

fn ensure_finite_values(
    values: impl IntoIterator<Item = f32>,
    model_name: &str,
    head_name: &str,
) -> Result<(), MLError> {
    if values.into_iter().any(|value| !value.is_finite()) {
        return Err(MLError::RuntimeFailed(
            model_name.to_string(),
            format!("{head_name} output contains non-finite values"),
        ));
    }
    Ok(())
}

fn input_matrix(rows: &[Vec<f32>], n_features: usize) -> Result<tract_ndarray::Array2<f32>, MLError> {
    if n_features == 0 {
        return Err(MLError::ConfigInvalid("model runtime feature count is zero"));
    }
    for (idx, row) in rows.iter().enumerate() {
        if row.len() < n_features {
            return Err(MLError::ConfigInvalid(format!(
                "model runtime row {idx} has {} features, expected at least {n_features}",
                row.len()
            )));
        }
    }

    Ok(tract_ndarray::Array2::<f32>::from_shape_fn(
        (rows.len(), n_features),
        |(i, j)| rows[i][j],
    ))
}

fn load_model(model_path: &Path, model_name: &str, features: usize) -> Result<OnnxModel, MLError> {
    log!(MLLog::ModelLoading(model_name.to_string(), features));

    let start = Instant::now();
    let result = load_model_inner(model_path, model_name, features);
    let elapsed_ms = start.elapsed().as_millis() as u64;
    log!(MLLog::ModelLoadComplete(model_name.to_string(), elapsed_ms));

    result
}

fn load_model_inner(model_path: &Path, model_name: &str, features: usize) -> Result<OnnxModel, MLError> {
    let mut onnx_model = onnx()
        .model_for_path(model_path)
        .map_err(|e| MLError::ModelLoadFailed(model_path.to_path_buf(), format!("parse ONNX: {e}")))?;

    if let Some(onnx_dim) = introspect_input_features(&onnx_model) {
        let matched = onnx_dim == features;
        log!(MLLog::OnnxShapeChecked(
            model_name.to_string(),
            features,
            onnx_dim,
            matched,
        ));
        if !matched {
            return Err(MLError::FeatureMismatch(model_path.to_path_buf(), features, onnx_dim));
        }
    }

    let batch = onnx_model.symbols.sym("N");
    onnx_model
        .set_input_fact(0, f32::fact([TDim::from(batch), features.to_dim()]).into())
        .map_err(|e| MLError::ModelLoadFailed(model_path.to_path_buf(), format!("set_input_fact: {e}")))?;

    let model = onnx_model
        .into_optimized()
        .and_then(|m| m.into_runnable())
        .map_err(|e| MLError::ModelLoadFailed(model_path.to_path_buf(), format!("optimize/runnable: {e}")))?;

    Ok(OnnxModel {
        name: model_name.to_string(),
        model,
    })
}

fn introspect_input_features(model: &InferenceModel) -> Option<usize> {
    let fact = model.input_fact(0).ok()?;
    let rank = fact.shape.rank().concretize()? as usize;
    if rank == 0 {
        return None;
    }
    let last = fact.shape.dim(rank - 1)?;
    last.concretize()?.to_usize().ok()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn workspace_model(file: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../models").join(file)
    }

    #[test]
    fn introspect_v10_autoencoder_input_is_31() {
        let ae_path = workspace_model("deep_autoencoder.onnx");
        if !ae_path.exists() {
            eprintln!("skipping: models/deep_autoencoder.onnx absent");
            return;
        }
        let model = onnx().model_for_path(&ae_path).expect("load AE onnx");
        let dim = introspect_input_features(&model).expect("v10 AE should expose a concrete final-dim");
        assert_eq!(dim, 31, "v10 AE ONNX input dim changed unexpectedly");
    }

    #[test]
    fn introspect_v10_classifier_input_is_32() {
        let cls_path = workspace_model("classifier.onnx");
        if !cls_path.exists() {
            eprintln!("skipping: models/classifier.onnx absent");
            return;
        }
        let model = onnx().model_for_path(&cls_path).expect("load classifier onnx");
        let dim = introspect_input_features(&model).expect("v10 classifier should expose a concrete final-dim");
        assert_eq!(dim, 32, "v10 classifier ONNX input dim changed unexpectedly");
    }

    #[test]
    fn input_matrix_rejects_short_rows() {
        let rows = vec![vec![1.0, 2.0]];
        let err = input_matrix(&rows, 3).expect_err("short row should be rejected");
        assert!(matches!(err, MLError::ConfigInvalid { .. }), "got {err:?}");
    }

    #[test]
    fn classifier_runs_any_row_count_without_padding() {
        let cls_path = workspace_model("classifier.onnx");
        if !cls_path.exists() {
            eprintln!("skipping: models/classifier.onnx absent");
            return;
        }
        let model = load_model(&cls_path, "classifier", 32).expect("load classifier");
        for row_count in [1usize, 300] {
            let input = tract_ndarray::Array2::<f32>::zeros((row_count, 32));
            let outputs = model
                .model
                .run(tvec![input.into_tensor().into()])
                .expect("run classifier");
            assert_eq!(outputs[0].shape()[0], row_count);
        }
    }

    #[test]
    fn output_at_rejects_missing_output_head() {
        let outputs: TVec<TValue> = tvec![];

        let err = output_at(&outputs, 0, "test-model", "anomaly").expect_err("missing output should be rejected");

        assert!(matches!(err, MLError::RuntimeFailed { .. }), "got {err:?}");
    }

    #[test]
    fn collect_scalar_head_rejects_short_output() {
        let outputs: TVec<TValue> = tvec![tract_ndarray::arr1(&[0.5f32]).into_tensor().into()];

        let err =
            collect_scalar_head(&outputs, 0, 2, "test-model", "anomaly").expect_err("short output should be rejected");

        assert!(matches!(err, MLError::RuntimeFailed { .. }), "got {err:?}");
    }

    #[test]
    fn collect_scalar_head_rejects_non_finite_output() {
        let outputs: TVec<TValue> = tvec![tract_ndarray::arr1(&[f32::NAN]).into_tensor().into()];

        let err = collect_scalar_head(&outputs, 0, 1, "test-model", "anomaly")
            .expect_err("non-finite scalar output should be rejected");

        assert!(matches!(err, MLError::RuntimeFailed { .. }), "got {err:?}");
    }

    #[test]
    fn collect_matrix_rows_rejects_short_output() {
        let output = tract_ndarray::arr2(&[[0.2f32, 0.8]]);

        let err = collect_matrix_rows(output.view().into_dyn(), 2, "test-model", "classifier")
            .expect_err("short matrix output should be rejected");

        assert!(matches!(err, MLError::RuntimeFailed { .. }), "got {err:?}");
    }

    #[test]
    fn collect_matrix_rows_rejects_non_finite_output() {
        let output = tract_ndarray::arr2(&[[0.2f32, f32::INFINITY]]);

        let err = collect_matrix_rows(output.view().into_dyn(), 1, "test-model", "classifier")
            .expect_err("non-finite matrix output should be rejected");

        assert!(matches!(err, MLError::RuntimeFailed { .. }), "got {err:?}");
    }

    #[test]
    fn collect_matrix_rows_returns_requested_rows_only() {
        let output = tract_ndarray::arr2(&[[0.2f32, 0.8], [0.7, 0.3]]);

        let rows = collect_matrix_rows(output.view().into_dyn(), 1, "test-model", "classifier").expect("matrix rows");

        assert_eq!(rows, vec![vec![0.2, 0.8]]);
    }

    #[test]
    fn ensure_autoencoder_output_shape_rejects_mismatch() {
        let err = ensure_autoencoder_output_shape((1, 31), (2, 31), "test-model")
            .expect_err("mismatched autoencoder output shape should be rejected");

        assert!(matches!(err, MLError::RuntimeFailed { .. }), "got {err:?}");
    }
}
